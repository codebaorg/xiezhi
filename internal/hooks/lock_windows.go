//go:build windows

package hooks

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"xiezhi/internal/safeio"
)

const (
	seFileObject            = 1
	ownerSecurityInfo       = 0x00000001
	daclSecurityInfo        = 0x00000004
	aclSizeInformationClass = 2

	accessAllowedAceType              = 0
	accessDeniedAceType               = 1
	systemAuditAceType                = 2
	systemAlarmAceType                = 3
	accessDeniedObjectAceType         = 6
	accessDeniedCallbackAceType       = 10
	accessDeniedCallbackObjectAceType = 12
	systemMandatoryLabelAceType       = 17

	// Write/delete/permission-change rights rejected for Everyone / BUILTIN\Users.
	untrustedWriteMask = 0x40000000 | // GENERIC_WRITE
		0x10000000 | // GENERIC_ALL
		0x00010000 | // DELETE
		0x00040000 | // WRITE_DAC
		0x00080000 | // WRITE_OWNER
		0x00000002 | // FILE_WRITE_DATA
		0x00000004 | // FILE_APPEND_DATA
		0x00000010 | // FILE_WRITE_EA
		0x00000040 | // FILE_DELETE_CHILD
		0x00000100 // FILE_WRITE_ATTRIBUTES
)

var (
	advapi32                 = syscall.NewLazyDLL("advapi32.dll")
	procGetNamedSecurityInfo = advapi32.NewProc("GetNamedSecurityInfoW")
	procEqualSid             = advapi32.NewProc("EqualSid")
	procGetAclInformation    = advapi32.NewProc("GetAclInformation")
	procGetAce               = advapi32.NewProc("GetAce")
)

type tokenOwner struct {
	Owner *syscall.SID
}

type aclSizeInfo struct {
	AceCount      uint32
	AclBytesInUse uint32
	AclBytesFree  uint32
}

type aceHeader struct {
	AceType  byte
	AceFlags byte
	AceSize  uint16
}

type accessAllowedAce struct {
	Header   aceHeader
	Mask     uint32
	SidStart uint32
}

var errWouldBlock = safeio.ErrWouldBlock

func getTokenOwnerBuf(tok syscall.Token) (*syscall.SID, []byte, error) {
	var n uint32
	err := syscall.GetTokenInformation(tok, syscall.TokenOwner, nil, 0, &n)
	if err != nil && !errors.Is(err, syscall.ERROR_INSUFFICIENT_BUFFER) {
		return nil, nil, err
	}
	if n < uint32(unsafe.Sizeof(tokenOwner{})) {
		return nil, nil, errors.New("token_owner_too_short")
	}
	buf := make([]byte, n)
	if err := syscall.GetTokenInformation(tok, syscall.TokenOwner, &buf[0], n, &n); err != nil {
		return nil, nil, err
	}
	to := (*tokenOwner)(unsafe.Pointer(&buf[0]))
	if to.Owner == nil {
		return nil, nil, errors.New("token_owner_nil")
	}
	return to.Owner, buf, nil
}

// checkPrivateDirPerm verifies the real NTFS owner and DACL on dirPath and
// its immediate non-root parent (preventing delete/rename replacement of the
// ledger directory by untrusted principals). Owner must match the current
// process TokenOwner OR TokenUser (covering elevated admin tokens where default
// owner is BUILTIN\Administrators), DACL must be non-null, unknown/object/
// callback allow ACEs fail closed, and neither Everyone (S-1-1-0) nor
// BUILTIN\Users (S-1-5-32-545) may hold write/delete/ACL rights.
func checkPrivateDirPerm(dirPath string, _ os.FileInfo) error {
	proc, err := syscall.GetCurrentProcess()
	if err != nil {
		return errors.New("ledger_dir_perm_check_failed")
	}
	var tok syscall.Token
	if err := syscall.OpenProcessToken(proc, syscall.TOKEN_QUERY, &tok); err != nil {
		return errors.New("ledger_dir_perm_check_failed")
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return errors.New("ledger_dir_perm_check_failed")
	}
	tokOwnerSID, tokOwnerBuf, err := getTokenOwnerBuf(tok)
	if err != nil {
		return errors.New("ledger_dir_perm_check_failed")
	}
	everyoneSID, err := syscall.StringToSid("S-1-1-0")
	if err != nil {
		return errors.New("ledger_dir_perm_check_failed")
	}
	usersSID, err := syscall.StringToSid("S-1-5-32-545")
	if err != nil {
		return errors.New("ledger_dir_perm_check_failed")
	}
	defer func() {
		runtime.KeepAlive(tokOwnerBuf)
		runtime.KeepAlive(tu)
		runtime.KeepAlive(everyoneSID)
		runtime.KeepAlive(usersSID)
	}()

	if err := checkOneDirDACL(dirPath, tokOwnerSID, tu.User.Sid, everyoneSID, usersSID); err != nil {
		return err
	}
	parent := filepath.Dir(dirPath)
	if parent != "" && parent != dirPath && !safeio.IsRootPath(parent) {
		if err := checkOneDirDACL(parent, tokOwnerSID, tu.User.Sid, everyoneSID, usersSID); err != nil {
			return err
		}
	}
	return nil
}

func checkOneDirDACL(dirPath string, tokOwnerSID, tokUserSID, everyoneSID, usersSID *syscall.SID) error {
	p, err := syscall.UTF16PtrFromString(dirPath)
	if err != nil {
		return errors.New("ledger_dir_perm_check_failed")
	}
	var ownerSID, dacl, sd uintptr
	r1, _, _ := procGetNamedSecurityInfo.Call(
		uintptr(unsafe.Pointer(p)),
		seFileObject,
		ownerSecurityInfo|daclSecurityInfo,
		uintptr(unsafe.Pointer(&ownerSID)),
		0,
		uintptr(unsafe.Pointer(&dacl)),
		0,
		uintptr(unsafe.Pointer(&sd)),
	)
	if r1 != 0 || sd == 0 {
		return errors.New("ledger_dir_perm_check_failed")
	}
	defer syscall.LocalFree(syscall.Handle(sd))

	ownerOK := ownerSID != 0 && (equalSIDPtr(ownerSID, uintptr(unsafe.Pointer(tokOwnerSID))) ||
		equalSIDPtr(ownerSID, uintptr(unsafe.Pointer(tokUserSID))))
	if !ownerOK {
		return errors.New("ledger_dir_not_private")
	}
	// A NULL DACL grants full access to everyone.
	if dacl == 0 {
		return errors.New("ledger_dir_not_private")
	}

	var info aclSizeInfo
	ok, _, _ := procGetAclInformation.Call(
		dacl,
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
		aclSizeInformationClass,
	)
	if ok == 0 {
		return errors.New("ledger_dir_perm_check_failed")
	}
	for i := uint32(0); i < info.AceCount; i++ {
		var ace *accessAllowedAce
		okAce, _, _ := procGetAce.Call(dacl, uintptr(i), uintptr(unsafe.Pointer(&ace)))
		if okAce == 0 || ace == nil {
			return errors.New("ledger_dir_perm_check_failed")
		}
		switch ace.Header.AceType {
		case accessAllowedAceType:
			if ace.Mask&untrustedWriteMask == 0 {
				continue
			}
			sidPtr := uintptr(unsafe.Pointer(&ace.SidStart))
			if equalSIDPtr(sidPtr, uintptr(unsafe.Pointer(everyoneSID))) ||
				equalSIDPtr(sidPtr, uintptr(unsafe.Pointer(usersSID))) {
				return errors.New("ledger_dir_not_private")
			}
		case accessDeniedAceType, accessDeniedObjectAceType,
			accessDeniedCallbackAceType, accessDeniedCallbackObjectAceType,
			systemAuditAceType, systemAlarmAceType, systemMandatoryLabelAceType:
			// Deny/audit/label ACEs cannot grant write permissions.
			continue
		default:
			// Fail closed on object/callback allow ACEs (5, 9, 11) and any unknown ACE type.
			return errors.New("ledger_dir_not_private")
		}
	}
	return nil
}

func equalSIDPtr(a, b uintptr) bool {
	r, _, _ := procEqualSid.Call(a, b)
	return r != 0
}

func openLockFile(dirPath string, root *os.Root, lockName string) (*os.File, error) {
	return safeio.OpenLockFile(dirPath, root, lockName)
}

func openLockFileNoDeleteShare(dirPath string, root *os.Root, lockName string) (*os.File, error) {
	return safeio.OpenLockFile(dirPath, root, lockName)
}

func tryLockExclusive(f *os.File) error {
	return safeio.TryLockExclusive(f)
}

func unlockFile(f *os.File) error {
	return safeio.UnlockFile(f)
}
