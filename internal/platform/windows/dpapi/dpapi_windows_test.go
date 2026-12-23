//go:build windows

package dpapi

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

// setCall records one SetNamedSecurityInfo invocation made through the
// setNamedSecurityInfo seam.
type setCall struct {
	path  string
	info  windows.SECURITY_INFORMATION
	owner string
	group string
	dacl  *windows.ACL
}

func stubSetNamedSecurityInfo(t *testing.T, results ...error) *[]setCall {
	t.Helper()
	calls := &[]setCall{}
	orig := setNamedSecurityInfo
	t.Cleanup(func() { setNamedSecurityInfo = orig })
	setNamedSecurityInfo = func(objectName string, objectType windows.SE_OBJECT_TYPE, securityInformation windows.SECURITY_INFORMATION, owner *windows.SID, group *windows.SID, dacl *windows.ACL, sacl *windows.ACL) error {
		if objectType != windows.SE_FILE_OBJECT {
			t.Fatalf("object type = %v, want SE_FILE_OBJECT", objectType)
		}
		if sacl != nil {
			t.Fatal("SACL must never be set")
		}
		c := setCall{path: objectName, info: securityInformation, dacl: dacl}
		if owner != nil {
			c.owner = owner.String()
		}
		if group != nil {
			c.group = group.String()
		}
		*calls = append(*calls, c)
		i := len(*calls) - 1
		if i >= len(results) {
			t.Fatalf("unexpected SetNamedSecurityInfo call #%d", i+1)
		}
		return results[i]
	}
	return calls
}

const (
	sidSystem         = "S-1-5-18"
	sidAdministrators = "S-1-5-32-544"
)

// infoFirstAttempt is the unchanged pre-#152 call: owner, group and protected DACL.
const infoFirstAttempt = windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.OWNER_SECURITY_INFORMATION | windows.GROUP_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)

// infoFallback is the #152 retry: owner and protected DACL, group untouched.
const infoFallback = windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.OWNER_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)

// daclPart returns the "D:..." portion of an SDDL string.
func daclPart(t *testing.T, sddl string) string {
	t.Helper()
	i := strings.Index(sddl, "D:")
	if i < 0 {
		t.Fatalf("no DACL in %q", sddl)
	}
	return sddl[i:]
}

// The fallback must not widen or otherwise change the DACL: only the owner
// differs, and only SYSTEM and Administrators are granted access.
func TestHardenedSDDLFallbackKeepsIdenticalDACL(t *testing.T) {
	if got, want := daclPart(t, adminOwnedHardenedSDDL), daclPart(t, hardenedSDDL); got != want {
		t.Fatalf("fallback DACL %q differs from primary DACL %q", got, want)
	}
	if want := "D:P(A;;FA;;;SY)(A;;FA;;;BA)"; daclPart(t, hardenedSDDL) != want {
		t.Fatalf("primary DACL = %q, want %q", daclPart(t, hardenedSDDL), want)
	}
	if !strings.HasPrefix(adminOwnedHardenedSDDL, "O:BA ") || strings.Contains(adminOwnedHardenedSDDL, "G:") {
		t.Fatalf("fallback SDDL must set owner Administrators and no group: %q", adminOwnedHardenedSDDL)
	}
}

// Production path (LocalSystem): the first attempt succeeds and is exactly
// the pre-#152 call - owner SYSTEM, group SYSTEM, protected DACL - with no
// second call.
func TestSetHardenedACLFirstAttemptUnchanged(t *testing.T) {
	calls := stubSetNamedSecurityInfo(t, nil)
	if err := SetHardenedACL(`C:\x\auto-enroll.dpapi`); err != nil {
		t.Fatalf("SetHardenedACL: %v", err)
	}
	if len(*calls) != 1 {
		t.Fatalf("calls = %d, want 1", len(*calls))
	}
	c := (*calls)[0]
	if c.info != infoFirstAttempt || c.owner != sidSystem || c.group != sidSystem || c.dacl == nil || c.path != `C:\x\auto-enroll.dpapi` {
		t.Fatalf("first attempt = %+v", c)
	}
}

// #152: ERROR_INVALID_OWNER on the SYSTEM owner triggers exactly one retry
// with owner Administrators, the same protected DACL and no group change.
func TestSetHardenedACLFallsBackToAdministratorsOwnerOnInvalidOwner(t *testing.T) {
	calls := stubSetNamedSecurityInfo(t, syscall.Errno(1307), nil)
	if err := SetHardenedACL(`C:\x\dir`); err != nil {
		t.Fatalf("SetHardenedACL: %v", err)
	}
	if len(*calls) != 2 {
		t.Fatalf("calls = %d, want 2", len(*calls))
	}
	first, second := (*calls)[0], (*calls)[1]
	if first.info != infoFirstAttempt || first.owner != sidSystem {
		t.Fatalf("first attempt = %+v", first)
	}
	if second.info != infoFallback || second.owner != sidAdministrators || second.group != "" || second.dacl == nil || second.path != first.path {
		t.Fatalf("fallback attempt = %+v", second)
	}
}

// Any error other than ERROR_INVALID_OWNER is returned unchanged, without a
// retry (e.g. access denied must not be papered over).
func TestSetHardenedACLOtherErrorsAreNotRetried(t *testing.T) {
	for _, e := range []error{syscall.Errno(5), syscall.Errno(1308), syscall.Errno(2)} {
		calls := stubSetNamedSecurityInfo(t, e)
		err := SetHardenedACL(`C:\x\f`)
		if !errors.Is(err, e) {
			t.Fatalf("err = %v, want %v", err, e)
		}
		if len(*calls) != 1 {
			t.Fatalf("error %v: calls = %d, want 1 (no retry)", e, len(*calls))
		}
	}
}

// If the Administrators-owner fallback fails too, the call fails closed and
// the error names both attempts.
func TestSetHardenedACLFallbackFailureFailsClosed(t *testing.T) {
	calls := stubSetNamedSecurityInfo(t, syscall.Errno(1307), syscall.Errno(1307))
	err := SetHardenedACL(`C:\x\f`)
	if err == nil {
		t.Fatal("SetHardenedACL must fail when the fallback fails")
	}
	if !errors.Is(err, syscall.Errno(1307)) || !strings.Contains(err.Error(), "owner SYSTEM") || !strings.Contains(err.Error(), "Administrators fallback") {
		t.Fatalf("err = %v", err)
	}
	if len(*calls) != 2 {
		t.Fatalf("calls = %d, want 2", len(*calls))
	}
}

func isElevatedProcess() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func mustSD(t *testing.T, sddl string) *windows.SECURITY_DESCRIPTOR {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString(%q): %v", sddl, err)
	}
	return sd
}

// CheckHardenedDACL must accept exactly one SYSTEM and one Administrators
// full-control ACE in a protected DACL, in either order, and reject
// duplicates, a missing principal, a foreign principal, partial rights,
// inherited or inheritable ACEs, deny ACEs and an unprotected DACL
// (Codex CM-034 r1 finding 2).
func TestCheckHardenedDACL(t *testing.T) {
	accept := []string{
		"D:P(A;;FA;;;SY)(A;;FA;;;BA)",
		"D:P(A;;FA;;;BA)(A;;FA;;;SY)",
		"O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)",
		hardenedSDDL,
		adminOwnedHardenedSDDL,
		hardenedDACLSDDL,
	}
	for _, sddl := range accept {
		if err := CheckHardenedDACL(mustSD(t, sddl)); err != nil {
			t.Errorf("CheckHardenedDACL(%q) = %v, want accept", sddl, err)
		}
	}
	reject := map[string]string{
		"duplicate SYSTEM":         "D:P(A;;FA;;;SY)(A;;FA;;;SY)",
		"duplicate Administrators": "D:P(A;;FA;;;BA)(A;;FA;;;BA)",
		"SYSTEM missing":           "D:P(A;;FA;;;BA)",
		"Administrators missing":   "D:P(A;;FA;;;SY)",
		"empty DACL":               "D:P",
		"third principal":          "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)",
		"foreign instead of BA":    "D:P(A;;FA;;;SY)(A;;FA;;;BU)",
		"read only":                "D:P(A;;FR;;;SY)(A;;FA;;;BA)",
		"inherited ACE":            "D:P(A;ID;FA;;;SY)(A;;FA;;;BA)",
		"inheritable ACE":          "D:P(A;OICI;FA;;;SY)(A;;FA;;;BA)",
		"deny ACE":                 "D:P(D;;FA;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)",
		"not protected":            "D:(A;;FA;;;SY)(A;;FA;;;BA)",
	}
	for name, sddl := range reject {
		if err := CheckHardenedDACL(mustSD(t, sddl)); err == nil {
			t.Errorf("%s: CheckHardenedDACL(%q) accepted, want reject", name, sddl)
		}
	}
	if err := CheckHardenedDACL(nil); err == nil {
		t.Error("CheckHardenedDACL(nil) accepted")
	}
}

// CheckHardenedOwner accepts only LocalSystem and BUILTIN\Administrators as
// owner (the two owners SetHardenedACL assigns) and rejects any other owner,
// a missing owner and a nil descriptor (Codex CM-034 r2 finding 1).
func TestCheckHardenedOwner(t *testing.T) {
	for _, sddl := range []string{hardenedTempSDDL, adminOwnedTempSDDL, hardenedSDDL, adminOwnedHardenedSDDL} {
		if err := CheckHardenedOwner(mustSD(t, sddl)); err != nil {
			t.Errorf("CheckHardenedOwner(%q) = %v, want accept", sddl, err)
		}
	}
	reject := map[string]string{
		"BUILTIN\\Users":           "O:BUD:P(A;;FA;;;SY)(A;;FA;;;BA)",
		"Everyone":                 "O:WDD:P(A;;FA;;;SY)(A;;FA;;;BA)",
		"individual account":       "O:S-1-5-21-1-2-3-1001D:P(A;;FA;;;SY)(A;;FA;;;BA)",
		"individual administrator": "O:S-1-5-21-1-2-3-500D:P(A;;FA;;;SY)(A;;FA;;;BA)",
		"no owner":                 hardenedDACLSDDL,
	}
	for name, sddl := range reject {
		if err := CheckHardenedOwner(mustSD(t, sddl)); err == nil {
			t.Errorf("%s: CheckHardenedOwner(%q) accepted, want reject", name, sddl)
		}
	}
	if err := CheckHardenedOwner(nil); err == nil {
		t.Error("CheckHardenedOwner(nil) accepted")
	}
}

// createCall records one CreateFile invocation made through the createFile
// seam: the requested owner and whether the DACL is the hardened one.
type createCall struct {
	name, owner   string
	daclOK        bool
	access, share uint32
	createMode    uint32
}

func recordCreate(t *testing.T, name *uint16, access, share uint32, sa *windows.SecurityAttributes, createMode uint32) createCall {
	t.Helper()
	c := createCall{name: windows.UTF16PtrToString(name), access: access, share: share, createMode: createMode}
	if sa == nil || sa.SecurityDescriptor == nil {
		t.Fatal("CreateFile must receive a security descriptor")
	}
	if owner, _, err := sa.SecurityDescriptor.Owner(); err == nil && owner != nil {
		c.owner = owner.String()
	}
	c.daclOK = CheckHardenedDACL(sa.SecurityDescriptor) == nil
	return c
}

// The creation descriptor carries the owner: SYSTEM first, and only on
// ERROR_INVALID_OWNER exactly one retry with BUILTIN\Administrators, same
// name, same DACL, CREATE_NEW and no sharing. The owner read back from the
// handle is accepted when it is Administrators.
func TestCreateHardenedTempFileOwnerFallbackOn1307(t *testing.T) {
	origCreate, origGet := createFile, getSecurityInfo
	t.Cleanup(func() { createFile, getSecurityInfo = origCreate, origGet })
	var calls []createCall
	createFile = func(name *uint16, access uint32, share uint32, sa *windows.SecurityAttributes, createMode uint32, attrs uint32, template windows.Handle) (windows.Handle, error) {
		calls = append(calls, recordCreate(t, name, access, share, sa, createMode))
		if len(calls) == 1 {
			return windows.InvalidHandle, errInvalidOwner
		}
		// A real (default-descriptor) file stands in for the created one; the
		// descriptor read back from it is simulated below.
		return origCreate(name, access, share, nil, createMode, attrs, template)
	}
	getSecurityInfo = func(windows.Handle, windows.SE_OBJECT_TYPE, windows.SECURITY_INFORMATION) (*windows.SECURITY_DESCRIPTOR, error) {
		return mustSD(t, adminOwnedTempSDDL), nil
	}
	f, err := CreateHardenedTempFile(filepath.Join(t.TempDir(), "auto-enroll.dpapi"))
	if err != nil {
		t.Fatalf("CreateHardenedTempFile: %v", err)
	}
	f.Close()
	if len(calls) != 2 {
		t.Fatalf("CreateFile calls = %d, want 2", len(calls))
	}
	if calls[0].owner != sidSystem || calls[1].owner != sidAdministrators {
		t.Fatalf("owners = %s, %s; want SYSTEM then Administrators", calls[0].owner, calls[1].owner)
	}
	for i, c := range calls {
		if !c.daclOK || c.share != 0 || c.createMode != windows.CREATE_NEW || c.access != windows.GENERIC_WRITE || c.name != calls[0].name {
			t.Fatalf("call %d = %+v, want hardened DACL, no sharing, CREATE_NEW, GENERIC_WRITE, same name", i, c)
		}
	}
}

// Any CreateFile error other than ERROR_INVALID_OWNER is returned at once,
// without an owner fallback.
func TestCreateHardenedTempFileNoFallbackOnOtherErrors(t *testing.T) {
	orig := createFile
	t.Cleanup(func() { createFile = orig })
	calls := 0
	createFile = func(*uint16, uint32, uint32, *windows.SecurityAttributes, uint32, uint32, windows.Handle) (windows.Handle, error) {
		calls++
		return windows.InvalidHandle, windows.ERROR_ACCESS_DENIED
	}
	f, err := CreateHardenedTempFile(filepath.Join(t.TempDir(), "x"))
	if err == nil || f != nil || !errors.Is(err, windows.ERROR_ACCESS_DENIED) || calls != 1 {
		t.Fatalf("f=%v err=%v calls=%d, want nil file, ERROR_ACCESS_DENIED, 1 call", f, err, calls)
	}
}

// If neither SYSTEM nor Administrators may be assigned as owner, nothing is
// created and the error is returned (fail closed).
func TestCreateHardenedTempFileFallbackFailsClosed(t *testing.T) {
	orig := createFile
	t.Cleanup(func() { createFile = orig })
	calls := 0
	createFile = func(*uint16, uint32, uint32, *windows.SecurityAttributes, uint32, uint32, windows.Handle) (windows.Handle, error) {
		calls++
		return windows.InvalidHandle, errInvalidOwner
	}
	dir := t.TempDir()
	f, err := CreateHardenedTempFile(filepath.Join(dir, "x"))
	if err == nil || f != nil || !errors.Is(err, errInvalidOwner) || calls != 2 {
		t.Fatalf("f=%v err=%v calls=%d, want nil file, ERROR_INVALID_OWNER, 2 calls", f, err, calls)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("no file may be left behind, found %d", len(entries))
	}
}

// Codex CM-034 r2 counterexample: the DACL on the handle is the hardened one
// but the owner is someone else (e.g. the creator's default owner). The file
// must be removed before anything is written and an error returned.
func TestCreateHardenedTempFileRejectsForeignOwnerBeforeWrite(t *testing.T) {
	origCreate, origGet := createFile, getSecurityInfo
	t.Cleanup(func() { createFile, getSecurityInfo = origCreate, origGet })
	var created string
	createFile = func(name *uint16, access uint32, share uint32, sa *windows.SecurityAttributes, createMode uint32, attrs uint32, template windows.Handle) (windows.Handle, error) {
		created = windows.UTF16PtrToString(name)
		return origCreate(name, access, share, nil, createMode, attrs, template)
	}
	getSecurityInfo = func(windows.Handle, windows.SE_OBJECT_TYPE, windows.SECURITY_INFORMATION) (*windows.SECURITY_DESCRIPTOR, error) {
		return mustSD(t, "O:BUD:P(A;;FA;;;SY)(A;;FA;;;BA)"), nil
	}
	f, err := CreateHardenedTempFile(filepath.Join(t.TempDir(), "auto-enroll.dpapi"))
	if err == nil {
		f.Close()
		t.Fatal("CreateHardenedTempFile must fail when the owner is not SYSTEM or Administrators")
	}
	if !strings.Contains(err.Error(), "nothing written") || !strings.Contains(err.Error(), "owner") {
		t.Fatalf("err = %v", err)
	}
	if _, statErr := os.Stat(created); !os.IsNotExist(statErr) {
		t.Fatalf("temp %s must be removed, stat err = %v", created, statErr)
	}
}

// CreateHardenedTempFile must create a NEW, uniquely named file whose owner
// (SYSTEM or Administrators) and protected DACL are both already in place
// before anything is written, and must not touch a leftover "<path>.tmp"
// from an earlier version (Codex CM-034 r1 finding 1, r2 finding 1). Only an
// elevated token or SYSTEM may assign those owners, so a non-elevated token
// is reported as SKIP with its reason, never as a pass; the non-elevated
// behaviour is TestCreateHardenedTempFileNonElevatedFailsClosed.
func TestCreateHardenedTempFileProtectedBeforeWrite(t *testing.T) {
	elevated := isElevatedProcess()
	t.Logf("process token elevated=%v", elevated)
	if !elevated {
		t.Skip("skip: process token is not elevated; SYSTEM/Administrators may only be assigned as owner by SYSTEM or an elevated administrator")
	}
	final := filepath.Join(t.TempDir(), "auto-enroll.dpapi")
	if err := os.WriteFile(final+".tmp", []byte("leftover"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := CreateHardenedTempFile(final)
	if err != nil {
		t.Fatalf("CreateHardenedTempFile: %v", err)
	}
	name := f.Name()
	if !strings.HasPrefix(name, final+".tmp-") || name == final+".tmp" {
		t.Fatalf("temp name %q is not a new unique name", name)
	}
	// Before any write: owner and DACL on the handle and on disk are hardened.
	hsd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetSecurityInfo(handle) before write: %v", err)
	}
	sd, err := windows.GetNamedSecurityInfo(name, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo before write: %v", err)
	}
	for what, d := range map[string]*windows.SECURITY_DESCRIPTOR{"handle": hsd, "name": sd} {
		if err := CheckHardenedOwner(d); err != nil {
			t.Fatalf("temp owner (%s) before first write: %v (%s)", what, err, d.String())
		}
		if err := CheckHardenedDACL(d); err != nil {
			t.Fatalf("temp DACL (%s) before first write: %v (%s)", what, err, d.String())
		}
	}
	t.Logf("temp before first write -> %s", sd.String())
	if info, err := os.Stat(name); err != nil || info.Size() != 0 {
		t.Fatalf("temp file must be empty before the caller writes: size=%v err=%v", info, err)
	}
	if _, err := f.Write([]byte("cipher")); err != nil {
		t.Fatalf("write to protected temp: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(final + ".tmp"); err != nil || string(b) != "leftover" {
		t.Fatalf("leftover .tmp must be untouched: %q %v", b, err)
	}
	f2, err := CreateHardenedTempFile(final)
	if err != nil {
		t.Fatalf("second CreateHardenedTempFile: %v", err)
	}
	defer f2.Close()
	if f2.Name() == name {
		t.Fatal("temp names must be unique")
	}
}

// In a non-elevated token neither SYSTEM nor Administrators may be assigned
// as owner: CreateHardenedTempFile must fail with ERROR_INVALID_OWNER and
// leave no file behind (the store's SetHardenedACL on the directory fails in
// this token as well, so no store write was possible here before either).
func TestCreateHardenedTempFileNonElevatedFailsClosed(t *testing.T) {
	if isElevatedProcess() {
		t.Skip("skip: process token is elevated; this case needs a non-elevated token")
	}
	dir := t.TempDir()
	f, err := CreateHardenedTempFile(filepath.Join(dir, "auto-enroll.dpapi"))
	if err == nil {
		f.Close()
		t.Fatal("CreateHardenedTempFile must fail closed in a non-elevated token")
	}
	if !errors.Is(err, errInvalidOwner) {
		t.Fatalf("err = %v, want ERROR_INVALID_OWNER", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("no file may be left behind, found %d", len(entries))
	}
}

// If the protection is not in place on the created file (simulated by a
// CreateFile that ignores the security attributes), nothing is written, the
// file is removed and an error is returned.
func TestCreateHardenedTempFileFailsClosedWithoutProtection(t *testing.T) {
	orig := createFile
	t.Cleanup(func() { createFile = orig })
	var created string
	createFile = func(name *uint16, access uint32, mode uint32, sa *windows.SecurityAttributes, createmode uint32, attrs uint32, templatefile windows.Handle) (windows.Handle, error) {
		created = windows.UTF16PtrToString(name)
		return orig(name, access|windows.READ_CONTROL, mode, nil, createmode, attrs, templatefile)
	}
	final := filepath.Join(t.TempDir(), "auto-enroll.dpapi")
	f, err := CreateHardenedTempFile(final)
	if err == nil {
		f.Close()
		t.Fatal("CreateHardenedTempFile must fail when the DACL is not in place")
	}
	if !strings.Contains(err.Error(), "nothing written") {
		t.Fatalf("err = %v", err)
	}
	if created == "" {
		t.Fatal("createFile was not called")
	}
	if _, statErr := os.Stat(created); !os.IsNotExist(statErr) {
		t.Fatalf("unprotected temp %s must be removed, stat err = %v", created, statErr)
	}
}

// A CreateFile error (e.g. the name already exists under CREATE_NEW) is
// returned and no file handle is produced.
func TestCreateHardenedTempFileCreateError(t *testing.T) {
	orig := createFile
	t.Cleanup(func() { createFile = orig })
	createFile = func(*uint16, uint32, uint32, *windows.SecurityAttributes, uint32, uint32, windows.Handle) (windows.Handle, error) {
		return windows.InvalidHandle, syscall.Errno(80) // ERROR_FILE_EXISTS
	}
	f, err := CreateHardenedTempFile(filepath.Join(t.TempDir(), "x"))
	if err == nil || f != nil || !errors.Is(err, syscall.Errno(80)) {
		t.Fatalf("f=%v err=%v, want nil file and ERROR_FILE_EXISTS", f, err)
	}
}

// TestSetHardenedACLRealPathElevated applies the real security descriptor to
// a real directory and file. It only runs in an elevated token (the #152
// context and the context in which SYSTEM/Administrators-only ACLs make
// sense); a non-elevated token is reported as SKIP with its reason, never as
// a pass. In an elevated token a failure is a test failure. The DACL must
// hold exactly one SYSTEM and one Administrators full-control ACE.
//
// The file is hardened before its directory. The hardened directory DACL is
// protected and carries no inheritable ACE, so hardening the directory first
// strips every inherited ACE from a child that still has only inherited ACEs
// and leaves it with an empty DACL; its owner then has no WRITE_OWNER and the
// owner change fails with ERROR_ACCESS_DENIED. Store.Write never reaches that
// state: it hardens the directory before any file exists or only while the
// existing store file already has its own protected DACL, and it hardens only
// files that CreateHardenedTempFile created with the protected DACL. Hardening
// the file first keeps this test on that path, and the final pass re-reads
// both objects after both calls, so the directory step must also leave the
// already hardened file intact.
func TestSetHardenedACLRealPathElevated(t *testing.T) {
	elevated := isElevatedProcess()
	t.Logf("process token elevated=%v", elevated)
	if !elevated {
		t.Skip("skip: process token is not elevated; the hardened ACL path is only meaningful for SYSTEM or an elevated administrator")
	}
	dir := filepath.Join(t.TempDir(), "hardened")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "blob")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	checkHardened := func(p string) {
		t.Helper()
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatalf("GetNamedSecurityInfo(%s): %v", p, err)
		}
		owner, _, err := sd.Owner()
		if err != nil {
			t.Fatal(err)
		}
		if o := owner.String(); o != sidSystem && o != sidAdministrators {
			t.Fatalf("%s owner = %s, want SYSTEM or Administrators", p, o)
		}
		if err := CheckHardenedDACL(sd); err != nil {
			t.Fatalf("%s DACL: %v (%s)", p, err, sd.String())
		}
		t.Logf("%s -> %s", p, sd.String())
	}
	for _, p := range []string{file, dir} {
		if err := SetHardenedACL(p); err != nil {
			t.Fatalf("SetHardenedACL(%s) in an elevated token: %v", p, err)
		}
		checkHardened(p)
	}
	// Final state: both objects, after both calls.
	for _, p := range []string{file, dir} {
		checkHardened(p)
	}
}
