package store

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestEncryptDecryptRoundtrip(t *testing.T) {
	t.Parallel()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	plaintext := "super-secret-password-123"
	encrypted, err := aesGCMEncrypt(key, plaintext, nil)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if encrypted == plaintext {
		t.Error("encrypted should differ from plaintext")
	}

	decrypted, err := aesGCMDecrypt(key, encrypted, nil)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if decrypted != plaintext {
		t.Errorf("decrypted = %q, want %q", decrypted, plaintext)
	}
}

func TestDecryptPlaintext(t *testing.T) {
	t.Parallel()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	_, err := aesGCMDecrypt(key, "not-hex", nil)
	if err == nil {
		t.Error("expected error decrypting non-hex string")
	}
}

func TestWrongKey(t *testing.T) {
	t.Parallel()
	key1 := make([]byte, 32)
	key2 := make([]byte, 32)
	if _, err := rand.Read(key1); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(key2); err != nil {
		t.Fatal(err)
	}

	encrypted, err := aesGCMEncrypt(key1, "secret", nil)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	_, err = aesGCMDecrypt(key2, encrypted, nil)
	if err == nil {
		t.Error("expected error decrypting with wrong key")
	}
}

func TestEncPrefix(t *testing.T) {
	t.Parallel()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	encrypted, err := aesGCMEncrypt(key, "test-value", nil)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	prefixed := "enc:" + encrypted
	if !strings.HasPrefix(prefixed, "enc:") {
		t.Error("prefixed value should start with enc:")
	}

	_, err = hex.DecodeString(encrypted)
	if err != nil {
		t.Errorf("encrypted value should be valid hex: %v", err)
	}
}

func TestDecryptCiphertextTooShort(t *testing.T) {
	t.Parallel()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	_, err := aesGCMDecrypt(key, hex.EncodeToString([]byte("short")), nil)
	if err != errCiphertextTooShort {
		t.Errorf("got %v, want errCiphertextTooShort", err)
	}
}

func TestEncryptBadKeySize(t *testing.T) {
	t.Parallel()
	_, err := aesGCMEncrypt(make([]byte, 15), "data", nil)
	if err == nil {
		t.Error("expected error for 15-byte key")
	}
}

func TestDecryptBadKeySize(t *testing.T) {
	t.Parallel()
	_, err := aesGCMDecrypt(make([]byte, 15), hex.EncodeToString(make([]byte, 32)), nil)
	if err == nil {
		t.Error("expected error for 15-byte key")
	}
}

func TestEncryptEmptyString(t *testing.T) {
	t.Parallel()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	encrypted, err := aesGCMEncrypt(key, "", nil)
	if err != nil {
		t.Fatalf("encrypt empty: %v", err)
	}
	decrypted, err := aesGCMDecrypt(key, encrypted, nil)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if decrypted != "" {
		t.Errorf("decrypted = %q, want empty string", decrypted)
	}
}

func sealOldFormat(t *testing.T, key []byte, secret string) string {
	t.Helper()
	sealed, err := aesGCMEncrypt(key, secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	return "enc:" + sealed
}

func testKey(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func TestLoadCredentialKeys(t *testing.T) {
	t.Parallel()
	key, other := hex.EncodeToString(testKey(1)), hex.EncodeToString(testKey(2))
	for _, tc := range []struct {
		name, current, previous string
		wantErr                 string
	}{
		{name: "none"},
		{name: "current", current: key},
		{name: "both", current: key, previous: other},
		{"not hex", "pa55word", "", "ARTEX_CREDENTIAL_KEY: not valid hex"},
		{"one bad digit", key[:63] + "z", "", "ARTEX_CREDENTIAL_KEY: not valid hex"},
		{"short", key[:32], "", "ARTEX_CREDENTIAL_KEY: expected 32 bytes"},
		{"previous not hex", key, "pa55word", "ARTEX_CREDENTIAL_KEY_PREVIOUS: not valid hex"},
		{"previous short", key, other[:32], "ARTEX_CREDENTIAL_KEY_PREVIOUS: expected 32 bytes"},
		{"only previous", "", other, "ARTEX_CREDENTIAL_KEY is not"},
		{"same", key, strings.ToUpper(key), "are the same key"},
	} {
		env := map[string]string{"ARTEX_CREDENTIAL_KEY": tc.current, "ARTEX_CREDENTIAL_KEY_PREVIOUS": tc.previous}
		keys, err := LoadCredentialKeys(func(k string) string { return env[k] })
		if tc.wantErr == "" {
			if err != nil || hex.EncodeToString(keys.Current) != tc.current || hex.EncodeToString(keys.Previous) != tc.previous {
				t.Errorf("%s: %x, %v", tc.name, keys, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.wantErr)
			continue
		}
		for _, secret := range []string{tc.current, tc.previous, "'z'", "'p'"} {
			if secret != "" && strings.Contains(err.Error(), secret) {
				t.Errorf("%s: error quotes a key: %v", tc.name, err)
			}
		}
	}
}

func TestCredentialKeyID(t *testing.T) {
	t.Parallel()
	key := testKey(1)
	id := CredentialKeyID(key)
	if len(id) != 16 || id != CredentialKeyID(key) || id == CredentialKeyID(testKey(2)) || CredentialKeyID(nil) != "" {
		t.Errorf("id = %q", id)
	}
	sum := sha256.Sum256(key)
	if strings.HasPrefix(hex.EncodeToString(key), id) || strings.HasPrefix(hex.EncodeToString(sum[:]), id) {
		t.Error("the id is part of the key or of its plain hash")
	}
}

func TestSealBindsToPlace(t *testing.T) {
	t.Parallel()
	keys := CredentialKeys{Current: testKey(1)}
	place := passwordPlace(1, "app.example.com", "admin")
	sealed, err := keys.Seal("hunter2", place)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sealed, "enc:v2:"+CredentialKeyID(keys.Current)+":") {
		t.Fatalf("sealed = %q", sealed)
	}
	if got, state, err := keys.Open(sealed, place); err != nil || got != "hunter2" || state != SecretCurrent {
		t.Fatalf("Open = %q, %v, %v", got, state, err)
	}
	for name, other := range map[string]string{
		"engagement":     passwordPlace(2, "app.example.com", "admin"),
		"domain":         passwordPlace(1, "evil.example.com", "admin"),
		"username":       passwordPlace(1, "app.example.com", "root"),
		"shifted fields": passwordPlace(1, "app.example.co", "madmin"),
		"column":         secretPlace("task_credentials", "note", "1", "app.example.com", "admin"),
		"API key":        ClaudeAPIKeyPlace("app"),
	} {
		if got, _, err := keys.Open(sealed, other); err == nil || got != "" {
			t.Errorf("opened at another %s: %q", name, got)
		}
	}
	hexPart := sealed[strings.LastIndex(sealed, ":")+1:]
	if got, _, err := keys.Open("enc:"+hexPart, place); err == nil {
		t.Errorf("opened as the old format, without its place: %q", got)
	}
	header := sealed[:len(sealed)-len(hexPart)]
	if got, err := aesGCMDecrypt(keys.Current, hexPart, []byte(header+place)); err != nil || got != "hunter2" {
		t.Errorf("not sealed with its header and place: %q, %v", got, err)
	}
	noHeader, err := aesGCMEncrypt(keys.Current, "hunter2", []byte(place))
	if err != nil {
		t.Fatal(err)
	}
	if got, _, err := keys.Open(header+noHeader, place); err == nil {
		t.Errorf("opened a value whose header is not authenticated: %q", got)
	}
	old := sealOldFormat(t, keys.Current, "hunter2")
	if got, _, err := keys.Open(header+strings.TrimPrefix(old, "enc:"), place); err == nil {
		t.Errorf("opened an old value relabeled as the new format: %q", got)
	}
}

func TestOpenWithRotatedKeys(t *testing.T) {
	t.Parallel()
	const place = "p"
	oldKeys := CredentialKeys{Current: testKey(1)}
	rotated := CredentialKeys{Current: testKey(2), Previous: testKey(1)}
	bound, err := oldKeys.Seal("hunter2", place)
	if err != nil {
		t.Fatal(err)
	}
	current, err := rotated.Seal("hunter2", place)
	if err != nil {
		t.Fatal(err)
	}
	unbound := sealOldFormat(t, testKey(1), "hunter2")
	for name, tc := range map[string]struct {
		stored string
		keys   CredentialKeys
		state  SecretState
		errHas string
	}{
		"current":              {current, rotated, SecretCurrent, ""},
		"previous":             {bound, rotated, SecretPreviousKey, ""},
		"old format":           {unbound, oldKeys, SecretOldFormat, ""},
		"previous, old format": {unbound, rotated, SecretPreviousKey, ""},
		"key gone":             {bound, CredentialKeys{Current: testKey(2)}, 0, "another key (key id " + CredentialKeyID(testKey(1)) + ")"},
		"old format, key gone": {unbound, CredentialKeys{Current: testKey(2)}, 0, "another key"},
		"no key":               {bound, CredentialKeys{}, 0, "ARTEX_CREDENTIAL_KEY is not set"},
		"old format, no key":   {unbound, CredentialKeys{}, 0, "ARTEX_CREDENTIAL_KEY is not set"},
		"truncated":            {bound[:30], oldKeys, 0, "damaged"},
		"cut short":            {bound[:len(bound)-2], oldKeys, 0, "damaged"},
		"new prefix alone":     {"enc:v2:", oldKeys, 0, "damaged"},
	} {
		got, state, err := tc.keys.Open(tc.stored, place)
		if tc.errHas != "" {
			if err == nil || got != "" || !strings.Contains(err.Error(), tc.errHas) {
				t.Errorf("%s: %q, %v, want error %q", name, got, err, tc.errHas)
			}
			continue
		}
		if err != nil || got != "hunter2" || state != tc.state {
			t.Errorf("%s: %q, %v, %v, want state %v", name, got, state, err, tc.state)
		}
	}
}

func TestSealWithoutKeyEscapesEncPrefix(t *testing.T) {
	t.Parallel()
	withKey := CredentialKeys{Current: testKey(1)}
	sealed, err := withKey.Seal("other secret", "p")
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"plain", "enc:x", "enc:plain:x", "enc:v2:x", sealed, sealOldFormat(t, testKey(1), "other secret")} {
		stored, err := CredentialKeys{}.Seal(secret, "p")
		if err != nil {
			t.Fatal(err)
		}
		for name, keys := range map[string]CredentialKeys{"no key": {}, "key": withKey} {
			if got, state, err := keys.Open(stored, "p"); err != nil || got != secret || state != SecretPlaintext {
				t.Errorf("%s: %q reads back as %q, %v, %v", name, secret, got, state, err)
			}
		}
	}
}

func TestSealOpenSecret(t *testing.T) {
	t.Parallel()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	sealed, err := SealSecret(key, "sk-ant-api03-x")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sealed, "enc:") || strings.Contains(sealed, "sk-ant") {
		t.Fatalf("sealed = %q", sealed)
	}
	if got, err := OpenSecret(key, sealed); err != nil || got != "sk-ant-api03-x" {
		t.Fatalf("OpenSecret = %q, %v", got, err)
	}
	if _, err := OpenSecret(nil, sealed); err == nil {
		t.Fatal("opened a sealed secret without a key")
	}
	other := make([]byte, 32)
	if _, err := OpenSecret(other, sealed); err == nil {
		t.Fatal("opened a sealed secret with the wrong key")
	}
	if got, err := OpenSecret(key, "plain"); err != nil || got != "plain" {
		t.Fatalf("plaintext = %q, %v", got, err)
	}
}
