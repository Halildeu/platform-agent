//go:build windows

package dpapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"platform-agent/internal/autoenroll"
)

// hardenedSDDL pins the DACL applied to the persisted config file. It
// gives full access to LocalSystem and to BUILTIN\Administrators, and
// denies everyone else by default (`D:P` makes the DACL protected — no
// inheritance from the parent directory).
//
// Decoded:
//   O:SY                Owner = LocalSystem
//   G:SY                Group = LocalSystem
//   D:P                 DACL is protected (no inheritance)
//   (A;;FA;;;SY)        Allow Full Access — SY = LocalSystem
//   (A;;FA;;;BA)        Allow Full Access — BA = BUILTIN\Administrators
const hardenedSDDL = "O:SY G:SY D:P(A;;FA;;;SY)(A;;FA;;;BA)"

// Read implements autoenroll.ConfigStore. ENOENT is translated into
// autoenroll.ErrEmptyStore so the runner can distinguish first-run from
// real I/O failure.
func (s *Store) Read(ctx context.Context) (autoenroll.PersistedConfig, error) {
	if err := ctx.Err(); err != nil {
		return autoenroll.PersistedConfig{}, err
	}
	raw, err := os.ReadFile(s.Path)
	if err != nil {
		if isNotExist(err) {
			return autoenroll.PersistedConfig{}, autoenroll.ErrEmptyStore
		}
		return autoenroll.PersistedConfig{}, fmt.Errorf("read persisted blob: %w", err)
	}
	if len(raw) == 0 {
		return autoenroll.PersistedConfig{}, autoenroll.ErrEmptyStore
	}
	plain, err := Unprotect(raw, s.Entropy)
	if err != nil {
		return autoenroll.PersistedConfig{}, fmt.Errorf("dpapi unprotect: %w", err)
	}
	return decodeConfig(plain)
}

// Write implements autoenroll.ConfigStore with atomic semantics and DACL
// hardening on both the temp file and (after rename) the final path.
func (s *Store) Write(ctx context.Context, cfg autoenroll.PersistedConfig) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	plain, err := encodeConfig(cfg)
	if err != nil {
		return err
	}
	cipher, err := Protect(plain, s.Entropy)
	if err != nil {
		return fmt.Errorf("dpapi protect: %w", err)
	}

	dir := filepath.Dir(s.Path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	if err := SetHardenedACL(dir); err != nil {
		return fmt.Errorf("harden dir acl: %w", err)
	}

	f, err := CreateHardenedTempFile(s.Path)
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := func() {
		_ = os.Remove(tmp)
	}
	if _, err := f.Write(cipher); err != nil {
		f.Close()
		cleanup()
		return fmt.Errorf("write temp %s: %w", tmp, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		cleanup()
		return fmt.Errorf("fsync temp %s: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close temp %s: %w", tmp, err)
	}
	if err := SetHardenedACL(tmp); err != nil {
		cleanup()
		return fmt.Errorf("harden temp acl: %w", err)
	}
	if err := os.Rename(tmp, s.Path); err != nil {
		cleanup()
		return fmt.Errorf("rename %s -> %s: %w", tmp, s.Path, err)
	}
	// Re-apply DACL on the final path in case rename did not carry it.
	if err := SetHardenedACL(s.Path); err != nil {
		return fmt.Errorf("harden final acl: %w", err)
	}
	return nil
}

// protect encrypts plain with CryptProtectData under
// CRYPTPROTECT_LOCAL_MACHINE so any process running as SYSTEM or as a
// member of Administrators on this machine can decrypt — but no
// other machine can. Entropy, when non-empty, binds the blob to this
// application.
func Protect(plain, entropy []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, errors.New("dpapi: empty plaintext")
	}
	in := windows.DataBlob{Size: uint32(len(plain)), Data: &plain[0]}
	var ent *windows.DataBlob
	if len(entropy) > 0 {
		ent = &windows.DataBlob{Size: uint32(len(entropy)), Data: &entropy[0]}
	}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, ent, 0, nil, windows.CRYPTPROTECT_LOCAL_MACHINE, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data))) //nolint:govet // OS-owned buffer release
	if out.Size == 0 || out.Data == nil {
		return nil, errors.New("dpapi: empty ciphertext")
	}
	buf := make([]byte, out.Size)
	copy(buf, unsafe.Slice(out.Data, out.Size))
	return buf, nil
}

// unprotect reverses protect. Codex F2 absorb: the flags argument to
// CryptUnprotectData must NOT carry CRYPTPROTECT_LOCAL_MACHINE — that flag
// is only meaningful on the protect side (scope selection). On the
// unprotect side it is rejected as ERROR_INVALID_PARAMETER on some
// Windows builds. We pass CRYPTPROTECT_UI_FORBIDDEN to make sure no UI
// prompt can ever appear from a SYSTEM service context.
func Unprotect(cipher, entropy []byte) ([]byte, error) {
	if len(cipher) == 0 {
		return nil, errors.New("dpapi: empty ciphertext")
	}
	in := windows.DataBlob{Size: uint32(len(cipher)), Data: &cipher[0]}
	var ent *windows.DataBlob
	if len(entropy) > 0 {
		ent = &windows.DataBlob{Size: uint32(len(entropy)), Data: &entropy[0]}
	}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, ent, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data))) //nolint:govet // OS-owned buffer release
	if out.Size == 0 || out.Data == nil {
		return nil, errors.New("dpapi: empty plaintext")
	}
	buf := make([]byte, out.Size)
	copy(buf, unsafe.Slice(out.Data, out.Size))
	return buf, nil
}

// hardenedDACLSDDL is the DACL of hardenedSDDL alone (no owner, no group).
const hardenedDACLSDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"

// hardenedTempSDDL and adminOwnedTempSDDL are the creation descriptors of a
// temp file: the protected DACL of hardenedSDDL together with the owner, so a
// new temp file never exists with the creator's default owner (Codex CM-034
// r2: the owner of an object can always rewrite its DACL). They use the same
// owner rule as SetHardenedACL: SYSTEM first, and only on ERROR_INVALID_OWNER
// BUILTIN\Administrators. Windows checks the requested owner when the object
// is created: a SID the token may not assign fails the CreateFile call with
// ERROR_INVALID_OWNER and no file is created.
const (
	hardenedTempSDDL   = "O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)"
	adminOwnedTempSDDL = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"
)

// fileAllAccess is FILE_ALL_ACCESS, the access mask of the SDDL right "FA".
const fileAllAccess = 0x001F01FF

// createFile and getSecurityInfo are seams for tests; production always calls
// windows.CreateFile and windows.GetSecurityInfo.
var (
	createFile      = windows.CreateFile
	getSecurityInfo = windows.GetSecurityInfo
)

// CreateHardenedTempFile creates a new, uniquely named file next to finalPath
// for an atomic write. CreateFile itself applies the complete protection -
// owner SYSTEM (or, only on ERROR_INVALID_OWNER, BUILTIN\Administrators) and
// the protected SYSTEM + Administrators DACL - and CREATE_NEW never reuses an
// existing file. Before the caller can write anything, the owner and the DACL
// are read back from the open handle and verified (CheckHardenedOwner,
// CheckHardenedDACL). If either is not in place the handle is closed, the
// still empty file is removed and an error is returned: no content is ever
// written to a file whose owner or DACL is not the hardened one. No privilege
// is enabled and no access is granted beyond SYSTEM and Administrators.
func CreateHardenedTempFile(finalPath string) (*os.File, error) {
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return nil, fmt.Errorf("temp name: %w", err)
	}
	name := finalPath + ".tmp-" + hex.EncodeToString(suffix[:])
	h, err := createProtectedFile(name, hardenedTempSDDL)
	if err != nil && errors.Is(err, errInvalidOwner) {
		// ERROR_INVALID_OWNER creates no file, so the same name is free.
		var fallbackErr error
		h, fallbackErr = createProtectedFile(name, adminOwnedTempSDDL)
		if fallbackErr != nil {
			return nil, fmt.Errorf("create protected temp %s: owner SYSTEM: %v; owner Administrators fallback: %w", name, err, fallbackErr)
		}
		err = nil
	}
	if err != nil {
		return nil, fmt.Errorf("create protected temp %s: %w", name, err)
	}
	if err := checkHandleProtection(h); err != nil {
		_ = windows.CloseHandle(h)
		if rmErr := os.Remove(name); rmErr != nil && !isNotExist(rmErr) {
			return nil, fmt.Errorf("temp file protection not in place, nothing written (%s): %w; the empty temp file could not be removed: %v", name, err, rmErr)
		}
		return nil, fmt.Errorf("temp file protection not in place, nothing written (%s): %w", name, err)
	}
	return os.NewFile(uintptr(h), name), nil
}

// createProtectedFile opens name with CREATE_NEW, no sharing and the given
// creation descriptor.
func createProtectedFile(name, sddl string) (windows.Handle, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("parse temp sddl: %w", err)
	}
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("temp name: %w", err)
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	return createFile(namePtr, windows.GENERIC_WRITE, 0, &sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
}

// checkHandleProtection reads the owner and the DACL of the open handle (the
// object actually written to, not a name) and verifies both. GENERIC_WRITE
// includes READ_CONTROL, which GetSecurityInfo needs for owner and DACL.
func checkHandleProtection(h windows.Handle) error {
	sd, err := getSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read owner and dacl from handle: %w", err)
	}
	if err := CheckHardenedOwner(sd); err != nil {
		return err
	}
	return CheckHardenedDACL(sd)
}

// CheckHardenedOwner reports whether the owner of sd is LocalSystem or
// BUILTIN\Administrators - the only owners SetHardenedACL ever assigns.
func CheckHardenedOwner(sd *windows.SECURITY_DESCRIPTOR) error {
	if sd == nil {
		return errors.New("no security descriptor")
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read owner: %w", err)
	}
	if owner == nil {
		return errors.New("no owner")
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return fmt.Errorf("system sid: %w", err)
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return fmt.Errorf("administrators sid: %w", err)
	}
	if !owner.Equals(system) && !owner.Equals(admins) {
		return fmt.Errorf("owner %s is neither SYSTEM nor Administrators", owner.String())
	}
	return nil
}

// CheckHardenedDACL reports whether sd carries the hardened DACL: protected,
// exactly one Allow FILE_ALL_ACCESS ACE for SYSTEM and exactly one for
// BUILTIN\Administrators, no ACE flags (not inherited, not inheritable) and
// nothing else. ACE order does not matter.
func CheckHardenedDACL(sd *windows.SECURITY_DESCRIPTOR) error {
	if sd == nil {
		return errors.New("no security descriptor")
	}
	control, _, err := sd.Control()
	if err != nil {
		return fmt.Errorf("read control: %w", err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("dacl is not protected")
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read dacl: %w", err)
	}
	if dacl == nil {
		return errors.New("no dacl")
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return fmt.Errorf("system sid: %w", err)
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return fmt.Errorf("administrators sid: %w", err)
	}
	systemACEs, adminACEs := 0, 0
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("read ace %d: %w", i, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("ace %d is not an allow ace (type %d)", i, ace.Header.AceType)
		}
		if ace.Header.AceFlags != 0 {
			return fmt.Errorf("ace %d has flags %#x", i, ace.Header.AceFlags)
		}
		if uint32(ace.Mask) != fileAllAccess {
			return fmt.Errorf("ace %d mask %#x is not full control", i, uint32(ace.Mask))
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		switch {
		case sid.Equals(system):
			systemACEs++
		case sid.Equals(admins):
			adminACEs++
		default:
			return fmt.Errorf("ace %d grants %s", i, sid.String())
		}
	}
	if systemACEs != 1 || adminACEs != 1 {
		return fmt.Errorf("want exactly one SYSTEM and one Administrators ace, got %d and %d", systemACEs, adminACEs)
	}
	return nil
}

// adminOwnedHardenedSDDL is the platform-agent#152 fallback: the SAME
// protected DACL as hardenedSDDL (SYSTEM + BUILTIN\Administrators only),
// with BUILTIN\Administrators as owner. Only the owner and DACL are taken
// from it; the group is left untouched.
const adminOwnedHardenedSDDL = "O:BA D:P(A;;FA;;;SY)(A;;FA;;;BA)"

// errInvalidOwner is ERROR_INVALID_OWNER (1307), "This security ID may not
// be assigned as the owner of this object."
const errInvalidOwner = syscall.Errno(1307)

// setNamedSecurityInfo is a seam for tests; production always calls
// windows.SetNamedSecurityInfo.
var setNamedSecurityInfo = windows.SetNamedSecurityInfo

// SetHardenedACL applies hardenedSDDL to path using SetNamedSecurityInfo.
// The DACL replaces any existing one; ownership is forced to SYSTEM so a
// tampered owner cannot regrant access to itself.
//
// platform-agent#152: assigning SYSTEM as owner needs SeRestorePrivilege
// (held by LocalSystem, the production service context). An elevated
// administrator token does not have it enabled, so the call fails with
// ERROR_INVALID_OWNER and the enrollment cannot be persisted. Only in that
// case the same protected DACL is applied once more with
// BUILTIN\Administrators as owner: a group SID present in the caller's token
// with SE_GROUP_OWNER may be assigned as owner without SeRestorePrivilege.
// The DACL is identical in both attempts, no access is granted to anyone
// other than SYSTEM and Administrators, no privilege is enabled, and if the
// fallback fails too the error is returned (fail closed). Any other error is
// returned unchanged without a retry.
func SetHardenedACL(path string) error {
	err := applyHardenedSDDL(path, hardenedSDDL, true)
	if err == nil || !errors.Is(err, errInvalidOwner) {
		return err
	}
	if fallbackErr := applyHardenedSDDL(path, adminOwnedHardenedSDDL, false); fallbackErr != nil {
		return fmt.Errorf("owner SYSTEM: %v; owner Administrators fallback: %w", err, fallbackErr)
	}
	return nil
}

// applyHardenedSDDL sets the owner and the protected DACL of path from sddl,
// and the group as well when withGroup is true.
func applyHardenedSDDL(path, sddl string, withGroup bool) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("parse sddl: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read owner from sddl: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read dacl from sddl: %w", err)
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION |
		windows.OWNER_SECURITY_INFORMATION |
		windows.PROTECTED_DACL_SECURITY_INFORMATION)
	var group *windows.SID
	if withGroup {
		group, _, err = sd.Group()
		if err != nil {
			return fmt.Errorf("read group from sddl: %w", err)
		}
		info |= windows.GROUP_SECURITY_INFORMATION
	}
	return setNamedSecurityInfo(path, windows.SE_FILE_OBJECT, info, owner, group, dacl, nil)
}
