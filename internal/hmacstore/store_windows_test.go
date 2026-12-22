//go:build windows

package hmacstore

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// skipIfNotElevated skips an end-to-end Write test only when the process
// token is NOT elevated: SYSTEM/Administrators-only hardening cannot be
// applied from a standard (or UAC-filtered) token, and production runs as
// LocalSystem or via an elevated installer. In an elevated token
// (platform-agent#152: interactive elevated administrator, and the Windows
// CI runner when elevated) SetHardenedACL must succeed, so a hardening error
// is reported as a FAILURE instead of being hidden behind a skip.
func skipIfNotElevated(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if windows.GetCurrentProcessToken().IsElevated() {
		return
	}
	if strings.Contains(err.Error(), "may not be assigned as the owner") ||
		strings.Contains(err.Error(), "harden") && strings.Contains(err.Error(), "acl") {
		t.Skipf("skip: process token is not elevated (got %v)", err)
	}
}

// TestStoreRoundTripWindows is the Windows-only DPAPI acceptance test
// Codex 019e7314 iter-1 must_fix #4 calls out: encrypt with
// machine-scope DPAPI, atomic temp+fsync+rename+DACL-harden onto the
// final path, then decrypt and decode. Exercises both Protect and
// Unprotect end-to-end so a regression in either side fails this test
// rather than the live SRB rollout.
func TestStoreRoundTripWindows(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hmac-credential.dpapi")
	store := New(path, nil)
	ctx := context.Background()

	original := Credential{
		DeviceID:        "423b6fc3-7497-4083-bd2f-5e2fe543bfe9",
		CredentialKeyID: "edc_022a7111-c4ce-4a39-bfc7-858bae74af53",
		Secret:          "4MuT4y8HQsTkYoC9BMG_gfSUVd1uxxFN9IlIdJhzKEU",
		ServerTime:      time.Now().UTC(),
		Issued:          time.Now().UTC(),
	}
	if err := store.Write(ctx, original); err != nil {
		skipIfNotElevated(t, err)
		t.Fatalf("Write: %v", err)
	}
	got, err := store.Read(ctx)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got.DeviceID != original.DeviceID || got.CredentialKeyID != original.CredentialKeyID || got.Secret != original.Secret {
		t.Fatalf("round-trip mismatch: got %+v want %+v", got, original)
	}
}

// TestStoreReadEmptyReturnsErrEmpty checks the explicit first-run
// signal — Read of a non-existent path returns ErrEmpty, not a generic
// I/O error. The runner branches on this to skip cold-start hydrate.
func TestStoreReadEmptyReturnsErrEmpty(t *testing.T) {
	dir := t.TempDir()
	store := New(filepath.Join(dir, "missing.dpapi"), nil)
	_, err := store.Read(context.Background())
	if !errors.Is(err, ErrEmpty) {
		t.Fatalf("expected ErrEmpty, got %v", err)
	}
}

// TestStoreWriteRefusesInvalidCredential verifies that Write fails fast
// when given a Credential with missing identity fields, instead of
// persisting an unreadable blob that Read would later treat as
// ErrInvalid. Acceptance from Codex 019e7314 constraint #4 (invalid
// credentials must never persist).
func TestStoreWriteRefusesInvalidCredential(t *testing.T) {
	dir := t.TempDir()
	store := New(filepath.Join(dir, "hmac-credential.dpapi"), nil)
	err := store.Write(context.Background(), Credential{
		// no DeviceID, CredentialKeyID, Secret, Issued
	})
	if err == nil {
		t.Fatal("Write must refuse to persist an invalid Credential")
	}
}

// TestStoreInvalidateRenames verifies Invalidate moves the blob to
// <path>.invalid and leaves an empty store (Read returns ErrEmpty).
func TestStoreInvalidateRenames(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hmac-credential.dpapi")
	store := New(path, nil)
	ctx := context.Background()

	if err := store.Write(ctx, Credential{
		DeviceID:        "device-srb",
		CredentialKeyID: "edc_abc",
		Secret:          "secret",
		ServerTime:      time.Now(),
		Issued:          time.Now(),
	}); err != nil {
		skipIfNotElevated(t, err)
		t.Fatalf("Write: %v", err)
	}
	if err := store.Invalidate(ctx); err != nil {
		t.Fatalf("Invalidate: %v", err)
	}
	if _, err := store.Read(ctx); !errors.Is(err, ErrEmpty) {
		t.Errorf("Read after Invalidate: got %v, want ErrEmpty", err)
	}
}
