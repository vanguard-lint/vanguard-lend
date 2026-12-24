package vault

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const password = "correct horse battery"

func newVault(t *testing.T) (*Vault, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "data", "lend.db")
	v, err := Create(path, password)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { v.Close() })
	return v, path
}

func TestRoundTripAcrossReopen(t *testing.T) {
	v, path := newVault(t)
	ctx := context.Background()
	if err := v.SetSecret(ctx, "TOKEN", "value-one"); err != nil {
		t.Fatal(err)
	}
	if err := v.SetSecret(ctx, "TOKEN", "value-two"); err != nil {
		t.Fatal(err)
	}
	if err := v.PutSealed(ctx, "rules", []byte("doc")); err != nil {
		t.Fatal(err)
	}
	v.Close()

	if _, err := Open(path, "not the password"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	if _, err := Create(path, "another password"); err == nil {
		t.Fatal("Create replaced an existing vault")
	}
	v, err := Open(path, password)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	if got, err := v.Secret(ctx, "TOKEN"); err != nil || got != "value-two" {
		t.Fatalf("secret = %q, %v", got, err)
	}
	if got, err := v.GetSealed(ctx, "rules"); err != nil || string(got) != "doc" {
		t.Fatalf("sealed = %q, %v", got, err)
	}
	if !v.CheckPassword(password) || v.CheckPassword(password+"x") {
		t.Fatal("CheckPassword is wrong")
	}
	if err := v.DeleteSecret(ctx, "TOKEN"); err != nil {
		t.Fatal(err)
	}
	if err := v.DeleteSecret(ctx, "TOKEN"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
}

func TestOpenMissing(t *testing.T) {
	if _, err := Open(filepath.Join(t.TempDir(), "none.db"), password); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("got %v", err)
	}
}

func TestNothingReadableOnDisk(t *testing.T) {
	v, path := newVault(t)
	ctx := context.Background()
	if err := v.SetSecret(ctx, "TOKEN", "plaintext-marker"); err != nil {
		t.Fatal(err)
	}
	if err := v.PutSealed(ctx, "rules", []byte("rules-marker")); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(path + "*")
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, marker := range []string{"plaintext-marker", "rules-marker", password} {
			if bytes.Contains(raw, []byte(marker)) {
				t.Fatalf("%s contains %q", f, marker)
			}
		}
	}
}

func TestEditsOutsideTheServerAreRefused(t *testing.T) {
	v, _ := newVault(t)
	ctx := context.Background()
	for _, n := range []string{"FIRST", "SECOND"} {
		if err := v.SetSecret(ctx, n, "value-"+n); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := v.db.Exec(`UPDATE secret SET value = (SELECT value FROM secret WHERE name = 'SECOND') WHERE name = 'FIRST'`); err != nil {
		t.Fatal(err)
	}
	if got, err := v.Secret(ctx, "FIRST"); err == nil {
		t.Fatalf("a swapped row was accepted: %q", got)
	}
}

func TestValueLimits(t *testing.T) {
	v, _ := newVault(t)
	for name, value := range map[string]string{
		"short": "1234567", "long": strings.Repeat("x", MaxSecret+1), "line break": "value\r\nX-Injected: 1",
	} {
		if err := v.SetSecret(context.Background(), "TOKEN", value); err == nil {
			t.Errorf("%s value was accepted", name)
		}
	}
	if _, err := Create(filepath.Join(t.TempDir(), "x.db"), "short"); err == nil {
		t.Error("short password was accepted")
	}
}

func TestAudit(t *testing.T) {
	v, path := newVault(t)
	ctx := context.Background()
	if _, err := v.Record(ctx, Entry{Agent: "old"}); err != nil {
		t.Fatal(err)
	}
	if _, err := v.db.Exec(`UPDATE audit SET at = ?`, time.Now().Add(-AuditRetention-time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	id, err := v.Record(ctx, Entry{Agent: "coder", Decision: "allow", Path: "/x"})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Finish(ctx, id, 204); err != nil {
		t.Fatal(err)
	}
	v.Close()
	v, err = Open(path, password)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	list, err := v.Audit(ctx, 10)
	if err != nil || len(list) != 1 || list[0].Agent != "coder" || list[0].Status != 204 {
		t.Fatalf("audit = %+v, %v", list, err)
	}
}
