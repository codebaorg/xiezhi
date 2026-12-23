//go:build windows && (amd64 || arm64)

package executil

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"xiezhi/internal/safeio"
)

const (
	createSuspended                 = 0x00000004
	createNewProcessGroup           = 0x00000200
	createUnicodeEnvironment        = 0x00000400
	extendedStartupInfoPresent      = 0x00080000
	procThreadAttributeHandleList   = 0x00020002
	jobObjectExtendedLimitInfoClass = 9
	jobObjectLimitKillOnJobClose    = 0x00002000
	waitObject0                     = 0x00000000
	stillActive                     = 259
)

var (
	kernel32                              = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW                  = kernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject           = kernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObj             = kernel32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject                = kernel32.NewProc("TerminateJobObject")
	procResumeThread                      = kernel32.NewProc("ResumeThread")
	procCreateProcessW                    = kernel32.NewProc("CreateProcessW")
	procInitializeProcThreadAttributeList = kernel32.NewProc("InitializeProcThreadAttributeList")
	procUpdateProcThreadAttribute         = kernel32.NewProc("UpdateProcThreadAttribute")
	procDeleteProcThreadAttributeList     = kernel32.NewProc("DeleteProcThreadAttributeList")
)

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type jobObjectExtendedLimitInformation struct {
	BasicLimitInformation jobObjectBasicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

type startupInfoEx struct {
	StartupInfo   syscall.StartupInfo
	AttributeList uintptr
}

// runOS creates an anonymous non-inheritable kill-on-close Job Object, spawns
// the child process with CREATE_SUSPENDED and an explicit
// PROC_THREAD_ATTRIBUTE_HANDLE_LIST containing ONLY the child's stdio handles
// (all parent pipe ends have HANDLE_FLAG_INHERIT cleared immediately after
// os.Pipe so stdin EOF propagates cleanly and concurrent invocations never leak
// pipes), attaches the process handle to the Job Object before any child code
// executes, and only then resumes the main thread. Any Job Object failure
// terminates the suspended child handle immediately and returns
// ErrJobAttachFailed. Never invokes taskkill by PID.
//
// Note: a narrow crash window exists if the host process itself is hard-killed
// between CreateProcessW(CREATE_SUSPENDED) and AssignProcessToJobObject;
// native verification on windows-latest is required in W2/W3.
func runOS(runCtx context.Context, spec Spec) (Result, error) {
	start := time.Now()
	if safeio.IsBatchScript(spec.Path) {
		return Result{ExitCode: -1, Duration: time.Since(start)}, errors.New("executil: batch scripts (.cmd/.bat) are not supported on Windows")
	}

	job, err := createAnonymousKillOnCloseJob()
	if err != nil {
		return Result{ExitCode: -1, Duration: time.Since(start)}, fmt.Errorf("%w: %v", ErrJobAttachFailed, err)
	}
	defer syscall.CloseHandle(job)

	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		return Result{ExitCode: -1, Duration: time.Since(start)}, fmt.Errorf("executil start: %w", err)
	}
	if err := setFileInherit(stdoutR, false); err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		return Result{ExitCode: -1, Duration: time.Since(start)}, fmt.Errorf("executil start: %w", err)
	}

	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		return Result{ExitCode: -1, Duration: time.Since(start)}, fmt.Errorf("executil start: %w", err)
	}
	if err := setFileInherit(stderrR, false); err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		_ = stderrR.Close()
		_ = stderrW.Close()
		return Result{ExitCode: -1, Duration: time.Since(start)}, fmt.Errorf("executil start: %w", err)
	}

	var stdinR, stdinW *os.File
	var nulHandle syscall.Handle
	var childStdin syscall.Handle
	var stdinOnce sync.Once
	closeStdinW := func() {
		stdinOnce.Do(func() {
			if stdinW != nil {
				_ = stdinW.Close()
			}
		})
	}
	closeChildStdin := func() {
		if stdinR != nil {
			_ = stdinR.Close()
			stdinR = nil
		}
		if nulHandle != 0 {
			_ = syscall.CloseHandle(nulHandle)
			nulHandle = 0
		}
	}
	closeParentPipes := func() {
		_ = stdoutR.Close()
		_ = stderrR.Close()
		closeStdinW()
	}

	if spec.Stdin != nil {
		stdinR, stdinW, err = os.Pipe()
		if err != nil {
			_ = stdoutW.Close()
			_ = stderrW.Close()
			closeParentPipes()
			return Result{ExitCode: -1, Duration: time.Since(start)}, fmt.Errorf("executil start: %w", err)
		}
		if err := setFileInherit(stdinW, false); err != nil {
			_ = stdoutW.Close()
			_ = stderrW.Close()
			closeChildStdin()
			closeParentPipes()
			return Result{ExitCode: -1, Duration: time.Since(start)}, fmt.Errorf("executil start: %w", err)
		}
		childStdin = syscall.Handle(stdinR.Fd())
	} else {
		nulPtr, uErr := syscall.UTF16PtrFromString("NUL")
		if uErr != nil {
			_ = stdoutW.Close()
			_ = stderrW.Close()
			closeParentPipes()
			return Result{ExitCode: -1, Duration: time.Since(start)}, fmt.Errorf("executil start: %w", uErr)
		}
		h, oErr := syscall.CreateFile(
			nulPtr,
			syscall.GENERIC_READ,
			syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,
			nil,
			syscall.OPEN_EXISTING,
			0,
			0,
		)
		if oErr != nil {
			_ = stdoutW.Close()
			_ = stderrW.Close()
			closeParentPipes()
			return Result{ExitCode: -1, Duration: time.Since(start)}, fmt.Errorf("executil start: %w", oErr)
		}
		nulHandle = h
		childStdin = h
	}

	childStdout := syscall.Handle(stdoutW.Fd())
	childStderr := syscall.Handle(stderrW.Fd())
	inheritHandles := uniqueValidHandles(childStdin, childStdout, childStderr)
	for _, h := range inheritHandles {
		if hErr := syscall.SetHandleInformation(h, syscall.HANDLE_FLAG_INHERIT, 1); hErr != nil {
			_ = stdoutW.Close()
			_ = stderrW.Close()
			closeChildStdin()
			closeParentPipes()
			return Result{ExitCode: -1, Duration: time.Since(start)}, fmt.Errorf("executil start: %w", hErr)
		}
	}

	appName, err := syscall.UTF16PtrFromString(spec.Path)
	if err != nil {
		_ = stdoutW.Close()
		_ = stderrW.Close()
		closeChildStdin()
		closeParentPipes()
		return Result{ExitCode: -1, Duration: time.Since(start)}, fmt.Errorf("executil start: %w", err)
	}
	cmdLinePtr, err := syscall.UTF16PtrFromString(buildCommandLine(spec.Path, spec.Args))
	if err != nil {
		_ = stdoutW.Close()
		_ = stderrW.Close()
		closeChildStdin()
		closeParentPipes()
		return Result{ExitCode: -1, Duration: time.Since(start)}, fmt.Errorf("executil start: %w", err)
	}
	var dirPtr *uint16
	if spec.Dir != "" {
		dirPtr, err = syscall.UTF16PtrFromString(spec.Dir)
		if err != nil {
			_ = stdoutW.Close()
			_ = stderrW.Close()
			closeChildStdin()
			closeParentPipes()
			return Result{ExitCode: -1, Duration: time.Since(start)}, fmt.Errorf("executil start: %w", err)
		}
	}
	envBlock := createEnvBlock(spec.Env)

	var attrSize uintptr
	_, _, _ = procInitializeProcThreadAttributeList.Call(0, 1, 0, uintptr(unsafe.Pointer(&attrSize)))
	if attrSize == 0 {
		_ = stdoutW.Close()
		_ = stderrW.Close()
		closeChildStdin()
		closeParentPipes()
		return Result{ExitCode: -1, Duration: time.Since(start)}, errors.New("executil start: attr_list_size_zero")
	}
	attrBuf := make([]byte, attrSize)
	attrList := uintptr(unsafe.Pointer(&attrBuf[0]))
	if r1, _, initErr := procInitializeProcThreadAttributeList.Call(attrList, 1, 0, uintptr(unsafe.Pointer(&attrSize))); r1 == 0 {
		_ = stdoutW.Close()
		_ = stderrW.Close()
		closeChildStdin()
		closeParentPipes()
		return Result{ExitCode: -1, Duration: time.Since(start)}, fmt.Errorf("executil start: %w", initErr)
	}

	if len(inheritHandles) > 0 {
		if r1, _, updErr := procUpdateProcThreadAttribute.Call(
			attrList,
			0,
			procThreadAttributeHandleList,
			uintptr(unsafe.Pointer(&inheritHandles[0])),
			uintptr(len(inheritHandles))*unsafe.Sizeof(inheritHandles[0]),
			0,
			0,
		); r1 == 0 {
			procDeleteProcThreadAttributeList.Call(attrList)
			runtime.KeepAlive(inheritHandles)
			runtime.KeepAlive(attrBuf)
			_ = stdoutW.Close()
			_ = stderrW.Close()
			closeChildStdin()
			closeParentPipes()
			return Result{ExitCode: -1, Duration: time.Since(start)}, fmt.Errorf("executil start: %w", updErr)
		}
	}

	var si startupInfoEx
	si.StartupInfo.Cb = uint32(unsafe.Sizeof(si))
	si.StartupInfo.Flags = syscall.STARTF_USESTDHANDLES
	si.StartupInfo.StdInput = childStdin
	si.StartupInfo.StdOutput = childStdout
	si.StartupInfo.StdErr = childStderr
	si.AttributeList = attrList

	var pi syscall.ProcessInformation
	flags := uint32(createSuspended | createNewProcessGroup | createUnicodeEnvironment | extendedStartupInfoPresent)
	rCreate, _, createErr := procCreateProcessW.Call(
		uintptr(unsafe.Pointer(appName)),
		uintptr(unsafe.Pointer(cmdLinePtr)),
		0,
		0,
		1,
		uintptr(flags),
		uintptr(unsafe.Pointer(&envBlock[0])),
		uintptr(unsafe.Pointer(dirPtr)),
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	// Delete the attribute list while attrBuf/inheritHandles are still alive.
	procDeleteProcThreadAttributeList.Call(attrList)
	runtime.KeepAlive(appName)
	runtime.KeepAlive(cmdLinePtr)
	runtime.KeepAlive(dirPtr)
	runtime.KeepAlive(envBlock)
	runtime.KeepAlive(inheritHandles)
	runtime.KeepAlive(attrBuf)
	runtime.KeepAlive(&si)

	// Always close child pipe ends in parent immediately after CreateProcessW.
	_ = stdoutW.Close()
	_ = stderrW.Close()
	closeChildStdin()
	if rCreate == 0 {
		closeParentPipes()
		res := Result{ExitCode: -1, Duration: time.Since(start)}
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			res.TimedOut = true
		} else if errors.Is(runCtx.Err(), context.Canceled) {
			res.Canceled = true
		}
		return res, fmt.Errorf("executil start: %w", createErr)
	}

	// Attach suspended process to kill-on-close Job before resuming any thread.
	if r1, _, assignErr := procAssignProcessToJobObj.Call(uintptr(job), uintptr(pi.Process)); r1 == 0 {
		_ = syscall.TerminateProcess(pi.Process, 1)
		_ = syscall.CloseHandle(pi.Thread)
		_ = syscall.CloseHandle(pi.Process)
		closeParentPipes()
		return Result{ExitCode: -1, Duration: time.Since(start)}, fmt.Errorf("%w: %v", ErrJobAttachFailed, assignErr)
	}

	if r1, _, resumeErr := procResumeThread.Call(uintptr(pi.Thread)); int32(r1) == -1 {
		_ = syscall.TerminateProcess(pi.Process, 1)
		_ = syscall.CloseHandle(pi.Thread)
		_ = syscall.CloseHandle(pi.Process)
		closeParentPipes()
		return Result{ExitCode: -1, Duration: time.Since(start)}, fmt.Errorf("executil resume: %w", resumeErr)
	}
	_ = syscall.CloseHandle(pi.Thread)
	defer syscall.CloseHandle(pi.Process)

	stdoutBuf := &limitedBuffer{limit: spec.MaxStdoutBytes}
	stderrBuf := &limitedBuffer{limit: spec.MaxStderrBytes}

	var ioWG sync.WaitGroup
	ioWG.Add(2)
	go func() {
		defer ioWG.Done()
		_, _ = io.Copy(stdoutBuf, stdoutR)
	}()
	go func() {
		defer ioWG.Done()
		_, _ = io.Copy(stderrBuf, stderrR)
	}()

	if stdinW != nil {
		go func(w *os.File, r io.Reader) {
			_, _ = io.Copy(w, r)
			closeStdinW()
		}(stdinW, spec.Stdin)
	}

	var waitRes uint32
	var waitErr error
	waitDone := make(chan struct{})
	go func() {
		waitRes, waitErr = syscall.WaitForSingleObject(pi.Process, syscall.INFINITE)
		close(waitDone)
	}()

	var cancelInvoked bool
	select {
	case <-waitDone:
	default:
		select {
		case <-waitDone:
		case <-runCtx.Done():
			cancelInvoked = true
			closeStdinW()
			if r1, _, _ := procTerminateJobObject.Call(uintptr(job), 1); r1 == 0 {
				// Direct handle fallback only (never by PID / never taskkill).
				_ = syscall.TerminateProcess(pi.Process, 1)
			}
			timer := time.NewTimer(spec.WaitDelay)
			select {
			case <-waitDone:
				timer.Stop()
			case <-timer.C:
			}
		}
	}

	closeStdinW()

	ioDone := make(chan struct{})
	go func() {
		ioWG.Wait()
		close(ioDone)
	}()
	ioTimer := time.NewTimer(spec.WaitDelay)
	select {
	case <-ioDone:
		ioTimer.Stop()
	case <-ioTimer.C:
		_ = stdoutR.Close()
		_ = stderrR.Close()
		<-ioDone
	}
	_ = stdoutR.Close()
	_ = stderrR.Close()

	dur := time.Since(start)
	res := Result{
		Stdout:          stdoutBuf.Bytes(),
		Stderr:          stderrBuf.Bytes(),
		StdoutTruncated: stdoutBuf.Truncated(),
		StderrTruncated: stderrBuf.Truncated(),
		Duration:        dur,
	}

	if cancelInvoked {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			res.TimedOut = true
			res.ExitCode = -1
			return res, runCtx.Err()
		}
		if errors.Is(runCtx.Err(), context.Canceled) {
			res.Canceled = true
			res.ExitCode = -1
			return res, runCtx.Err()
		}
	}

	if waitRes != waitObject0 {
		res.ExitCode = -1
		if waitErr != nil {
			return res, fmt.Errorf("executil wait: %w", waitErr)
		}
		return res, fmt.Errorf("executil wait returned %d", waitRes)
	}

	var exitCode uint32
	if err := syscall.GetExitCodeProcess(pi.Process, &exitCode); err != nil {
		res.ExitCode = -1
		return res, err
	}
	if exitCode == stillActive {
		res.ExitCode = -1
		return res, errors.New("executil: process_still_active")
	}
	res.ExitCode = int(exitCode)
	return res, nil
}

func setFileInherit(f *os.File, inherit bool) error {
	var flags uint32
	if inherit {
		flags = 1
	}
	return syscall.SetHandleInformation(syscall.Handle(f.Fd()), syscall.HANDLE_FLAG_INHERIT, flags)
}

func uniqueValidHandles(hs ...syscall.Handle) []syscall.Handle {
	out := make([]syscall.Handle, 0, len(hs))
	for _, h := range hs {
		if h == 0 || h == syscall.InvalidHandle {
			continue
		}
		dup := false
		for _, prev := range out {
			if prev == h {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, h)
		}
	}
	return out
}

func createAnonymousKillOnCloseJob() (syscall.Handle, error) {
	r1, _, createErr := procCreateJobObjectW.Call(0, 0)
	if r1 == 0 {
		return 0, createErr
	}
	job := syscall.Handle(r1)
	if err := syscall.SetHandleInformation(job, syscall.HANDLE_FLAG_INHERIT, 0); err != nil {
		_ = syscall.CloseHandle(job)
		return 0, err
	}
	var info jobObjectExtendedLimitInformation
	info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
	r2, _, setErr := procSetInformationJobObject.Call(
		uintptr(job),
		jobObjectExtendedLimitInfoClass,
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	if r2 == 0 {
		_ = syscall.CloseHandle(job)
		return 0, setErr
	}
	return job, nil
}

func buildCommandLine(path string, args []string) string {
	var b strings.Builder
	b.WriteString(syscall.EscapeArg(path))
	for _, a := range args {
		b.WriteByte(' ')
		b.WriteString(syscall.EscapeArg(a))
	}
	return b.String()
}

func createEnvBlock(env []string) []uint16 {
	if len(env) == 0 {
		return []uint16{0, 0}
	}
	sorted := make([]string, 0, len(env))
	for _, entry := range env {
		if strings.IndexByte(entry, 0) != -1 || entry == "" {
			continue
		}
		sorted = append(sorted, entry)
	}
	if len(sorted) == 0 {
		return []uint16{0, 0}
	}
	sort.Slice(sorted, func(i, j int) bool {
		ki, _, _ := strings.Cut(sorted[i], "=")
		kj, _, _ := strings.Cut(sorted[j], "=")
		return strings.ToUpper(ki) < strings.ToUpper(kj)
	})
	var out []uint16
	for _, entry := range sorted {
		out = append(out, utf16.Encode([]rune(entry))...)
		out = append(out, 0)
	}
	out = append(out, 0)
	return out
}
