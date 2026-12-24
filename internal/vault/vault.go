// Package vault stores secrets, rules, the proxy CA and the audit log in one
// SQLite file. Everything except audit rows and secret names is sealed.
package vault

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	_ "modernc.org/sqlite" // database/sql driver
)

// Limits on stored values.
const (
	MinPassword = 12
	MinSecret   = 8 // shorter values would mask unrelated response text
	MaxSecret   = 8 << 10
)

// AuditRetention is how long audit rows are kept. Open removes older rows.
const AuditRetention = 90 * 24 * time.Hour

// Errors callers act on.
var (
	ErrNotInitialized = errors.New("the vault does not exist yet")
	ErrWrongPassword  = errors.New("wrong password")
	ErrNotFound       = errors.New("not found")
)

const schemaSQL = `
CREATE TABLE IF NOT EXISTS meta   (name TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS sealed (name TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS secret (name TEXT PRIMARY KEY, value BLOB NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL, session TEXT NOT NULL, agent TEXT NOT NULL,
  method TEXT NOT NULL, scheme TEXT NOT NULL, host TEXT NOT NULL, path TEXT NOT NULL,
  decision TEXT NOT NULL, reason TEXT NOT NULL, rule TEXT NOT NULL, secret TEXT NOT NULL,
  status INTEGER NOT NULL DEFAULT 0
);`

// Vault is an unlocked store. It is safe for concurrent use.
type Vault struct {
	db       *sql.DB
	aead     cipher.AEAD
	salt     []byte
	verifier [sha256.Size]byte

	authMu sync.Mutex // one key derivation at a time bounds memory
}

// Exists reports whether a vault was created at path.
func Exists(path string) (bool, error) {
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	db, err := openDB(path)
	if err != nil {
		return false, err
	}
	defer db.Close()
	var n int
	err = db.QueryRow(`SELECT count(*) FROM meta WHERE name = 'dek'`).Scan(&n)
	return n == 1, err
}

func openDB(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schemaSQL); err != nil {
		db.Close()
		return nil, fmt.Errorf("open vault %s: %w", path, err)
	}
	return db, nil
}

// Create makes a new vault protected by password, then opens it.
func Create(path, password string) (*Vault, error) {
	if utf8.RuneCountInString(password) < MinPassword {
		return nil, fmt.Errorf("the password needs at least %d characters", MinPassword)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// Create the file first so that it never exists with wider permissions.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	db, err := openDB(path)
	if err != nil {
		return nil, err
	}
	defer db.Close()

	salt, dek := make([]byte, 16), make([]byte, 32)
	_, _ = rand.Read(salt) // crypto/rand.Read never returns an error
	_, _ = rand.Read(dek)
	kek, err := newAEAD(deriveKey(password, salt))
	if err != nil {
		return nil, err
	}
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no effect after Commit
	// A plain INSERT fails on an existing vault, so its key is never replaced.
	for name, value := range map[string][]byte{"version": []byte("1"), "salt": salt, "dek": seal(kek, "dek", dek)} {
		if _, err := tx.Exec(`INSERT INTO meta (name, value) VALUES (?, ?)`, name, value); err != nil {
			return nil, fmt.Errorf("create vault: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	db.Close()
	return Open(path, password)
}

// Open unlocks an existing vault.
func Open(path, password string) (*Vault, error) {
	ok, err := Exists(path)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrNotInitialized
	}
	db, err := openDB(path)
	if err != nil {
		return nil, err
	}
	v := &Vault{db: db}
	if err := v.unlock(password); err != nil {
		db.Close()
		return nil, err
	}
	cutoff := time.Now().Add(-AuditRetention).UnixMilli()
	if _, err := db.Exec(`DELETE FROM audit WHERE at < ?`, cutoff); err != nil {
		db.Close()
		return nil, fmt.Errorf("prune audit log: %w", err)
	}
	return v, nil
}

func (v *Vault) unlock(password string) error {
	meta := map[string][]byte{}
	for _, name := range []string{"version", "salt", "dek"} {
		var value []byte
		if err := v.db.QueryRow(`SELECT value FROM meta WHERE name = ?`, name).Scan(&value); err != nil {
			return fmt.Errorf("read vault header %q: %w", name, err)
		}
		meta[name] = value
	}
	if string(meta["version"]) != "1" {
		return fmt.Errorf("vault version %q is not supported by this build", meta["version"])
	}
	v.salt = meta["salt"]
	key := deriveKey(password, v.salt)
	kek, err := newAEAD(key)
	if err != nil {
		return err
	}
	dek, err := unseal(kek, "dek", meta["dek"])
	if err != nil {
		return ErrWrongPassword
	}
	v.verifier = sha256.Sum256(key)
	v.aead, err = newAEAD(dek)
	return err
}

// Close releases the database.
func (v *Vault) Close() error { return v.db.Close() }

// CheckPassword verifies the operator password.
func (v *Vault) CheckPassword(password string) bool {
	v.authMu.Lock()
	defer v.authMu.Unlock()
	got := sha256.Sum256(deriveKey(password, v.salt))
	return subtle.ConstantTimeCompare(got[:], v.verifier[:]) == 1
}

func deriveKey(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 3, 64<<10, 4, 32)
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// seal binds the ciphertext to its label, so rows cannot be swapped.
func seal(aead cipher.AEAD, label string, plain []byte) []byte {
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(plain)+aead.Overhead())
	_, _ = rand.Read(nonce) // crypto/rand.Read never returns an error
	return aead.Seal(nonce, nonce, plain, []byte(label))
}

func unseal(aead cipher.AEAD, label string, box []byte) ([]byte, error) {
	if len(box) < aead.NonceSize() {
		return nil, errors.New("sealed value is truncated")
	}
	plain, err := aead.Open(nil, box[:aead.NonceSize()], box[aead.NonceSize():], []byte(label))
	if err != nil {
		return nil, fmt.Errorf("%s was changed outside vanguard-lend", label)
	}
	return plain, nil
}

// SecretInfo describes a secret without its value.
type SecretInfo struct {
	Name      string    `json:"name"`
	UpdatedAt time.Time `json:"updated_at"`
}

// SetSecret stores or replaces a value.
func (v *Vault) SetSecret(ctx context.Context, name, value string) error {
	if len(value) < MinSecret || len(value) > MaxSecret {
		return fmt.Errorf("a secret needs %d to %d bytes, got %d", MinSecret, MaxSecret, len(value))
	}
	for _, c := range []byte(value) {
		if c < 0x20 || c == 0x7f {
			return errors.New("a secret must not contain control characters or line breaks")
		}
	}
	_, err := v.db.ExecContext(ctx, `INSERT INTO secret (name, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT (name) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		name, seal(v.aead, "secret:"+name, []byte(value)), time.Now().UnixMilli())
	return err
}

// Secret returns a value for injection. No API route exposes it.
func (v *Vault) Secret(ctx context.Context, name string) (string, error) {
	var box []byte
	err := v.db.QueryRowContext(ctx, `SELECT value FROM secret WHERE name = ?`, name).Scan(&box)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	plain, err := unseal(v.aead, "secret:"+name, box)
	return string(plain), err
}

// Secrets lists stored names.
func (v *Vault) Secrets(ctx context.Context) ([]SecretInfo, error) {
	rows, err := v.db.QueryContext(ctx, `SELECT name, updated_at FROM secret ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []SecretInfo{}
	for rows.Next() {
		var s SecretInfo
		var ms int64
		if err := rows.Scan(&s.Name, &ms); err != nil {
			return nil, err
		}
		s.UpdatedAt = time.UnixMilli(ms).UTC()
		list = append(list, s)
	}
	return list, rows.Err()
}

// DeleteSecret removes a value.
func (v *Vault) DeleteSecret(ctx context.Context, name string) error {
	res, err := v.db.ExecContext(ctx, `DELETE FROM secret WHERE name = ?`, name)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(ErrNotFound, err)
	}
	return nil
}

// PutSealed stores a named document, such as the rule file, encrypted and
// protected against edits made outside the server.
func (v *Vault) PutSealed(ctx context.Context, name string, doc []byte) error {
	_, err := v.db.ExecContext(ctx, `INSERT INTO sealed (name, value) VALUES (?, ?)
		ON CONFLICT (name) DO UPDATE SET value = excluded.value`, name, seal(v.aead, "sealed:"+name, doc))
	return err
}

// GetSealed reads a document stored by PutSealed.
func (v *Vault) GetSealed(ctx context.Context, name string) ([]byte, error) {
	var box []byte
	err := v.db.QueryRowContext(ctx, `SELECT value FROM sealed WHERE name = ?`, name).Scan(&box)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return unseal(v.aead, "sealed:"+name, box)
}
