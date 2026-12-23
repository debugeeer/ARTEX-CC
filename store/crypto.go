package store

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var errCiphertextTooShort = errors.New("ciphertext too short")

func aesGCMEncrypt(key []byte, plaintext string, additionalData []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("nonce: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), additionalData)
	return hex.EncodeToString(sealed), nil
}

func aesGCMDecrypt(key []byte, cipherHex string, additionalData []byte) (string, error) {
	data, err := hex.DecodeString(cipherHex)
	if err != nil {
		return "", fmt.Errorf("hex decode: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("gcm: %w", err)
	}
	if len(data) < gcm.NonceSize() {
		return "", errCiphertextTooShort
	}
	nonce, ct := data[:gcm.NonceSize()], data[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, additionalData)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// SealSecret encrypts a secret kept outside the database the way stored
// credentials are encrypted: "enc:" and the hex AES-256-GCM sealed value.
func SealSecret(key []byte, plaintext string) (string, error) {
	enc, err := aesGCMEncrypt(key, plaintext, nil)
	if err != nil {
		return "", err
	}
	return "enc:" + enc, nil
}

// OpenSecret reverses SealSecret. A value without the "enc:" prefix was
// stored in plaintext, without a key, and is returned as it is.
func OpenSecret(key []byte, stored string) (string, error) {
	sealed, ok := strings.CutPrefix(stored, "enc:")
	if !ok {
		return stored, nil
	}
	if key == nil {
		return "", errors.New("the secret is encrypted and ARTEX_CREDENTIAL_KEY is not set")
	}
	return aesGCMDecrypt(key, sealed, nil)
}

const (
	// boundPrefix starts a secret encrypted for one place: the prefix, the id
	// of its key, a colon and the hex AES-256-GCM sealed value.
	boundPrefix = "enc:v2:"
	// escapedPrefix marks a secret stored without a key that itself starts
	// with "enc:". No encrypted secret starts this way.
	escapedPrefix = "enc:plain:"
)

var boundSecret = regexp.MustCompile(`^enc:v2:([0-9a-f]{16}):([0-9a-f]{58,})$`)

// SecretState says how a stored secret is kept.
type SecretState int

const (
	SecretPlaintext SecretState = iota
	// SecretOldFormat is encrypted with the current key as ARTEX did through
	// 0.14.2: "enc:" and hex, not bound to a place.
	SecretOldFormat
	// SecretPreviousKey is encrypted with the previous key, in either format.
	SecretPreviousKey
	SecretCurrent
)

// CredentialKeys are the 32-byte keys that encrypt stored secrets. Current
// encrypts, and nil means new secrets are stored in plaintext. Previous only
// decrypts what a key rotation has not re-encrypted yet.
type CredentialKeys struct {
	Current  []byte
	Previous []byte
}

// LoadCredentialKeys reads ARTEX_CREDENTIAL_KEY and
// ARTEX_CREDENTIAL_KEY_PREVIOUS. Its errors never quote a key.
func LoadCredentialKeys(getenv func(string) string) (CredentialKeys, error) {
	const current, previous = "ARTEX_CREDENTIAL_KEY", "ARTEX_CREDENTIAL_KEY_PREVIOUS"
	var keys CredentialKeys
	var err error
	if v := getenv(current); v != "" {
		if keys.Current, err = parseCredentialKey(current, v); err != nil {
			return CredentialKeys{}, err
		}
	}
	v := getenv(previous)
	if v == "" {
		return keys, nil
	}
	if keys.Previous, err = parseCredentialKey(previous, v); err != nil {
		return CredentialKeys{}, err
	}
	if keys.Current == nil {
		return CredentialKeys{}, fmt.Errorf("%s is set but %s is not: set %s to the new key", previous, current, current)
	}
	if bytes.Equal(keys.Current, keys.Previous) {
		return CredentialKeys{}, fmt.Errorf("%s and %s are the same key: set %s to the key being replaced, or unset it", current, previous, previous)
	}
	return keys, nil
}

func parseCredentialKey(name, hexKey string) ([]byte, error) {
	key, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, fmt.Errorf("%s: not valid hex", name)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("%s: expected 32 bytes (64 hex chars), got %d bytes", name, len(key))
	}
	return key, nil
}

// CredentialKeyID names a key without revealing it: 64 bits of an HMAC under
// the key. It is empty for a nil key.
func CredentialKeyID(key []byte) string {
	if key == nil {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("artex-cc credential key id"))
	return hex.EncodeToString(mac.Sum(nil)[:8])
}

// secretPlace encodes where a secret is stored so that no two places share an
// encoding, whatever their parts contain.
func secretPlace(parts ...string) string {
	var b strings.Builder
	for _, p := range parts {
		fmt.Fprintf(&b, "%d:%s,", len(p), p)
	}
	return b.String()
}

// passwordPlace is a credential's unique key rather than its row id: the key
// is known before the insert and an upsert keeps it. A row moved to another
// domain or username stops decrypting.
func passwordPlace(taskID int64, domain, username string) string {
	return secretPlace("task_credentials", "password", strconv.FormatInt(taskID, 10), domain, username)
}

// ClaudeAPIKeyPlace is where the API key of a Claude account is stored.
func ClaudeAPIKeyPlace(accountID string) string {
	return secretPlace("claude-accounts", "artex-api-key", accountID)
}

// Seal returns secret as it is stored at place: encrypted with the current
// key, or in plaintext when there is none.
func (k CredentialKeys) Seal(secret, place string) (string, error) {
	if k.Current == nil {
		if strings.HasPrefix(secret, "enc:") {
			return escapedPrefix + secret, nil
		}
		return secret, nil
	}
	header := boundPrefix + CredentialKeyID(k.Current) + ":"
	sealed, err := aesGCMEncrypt(k.Current, secret, []byte(header+place))
	if err != nil {
		return "", err
	}
	return header + sealed, nil
}

// Open reverses Seal for a secret stored at place. It also reads the format
// used through 0.14.2, which nothing ties to a place.
func (k CredentialKeys) Open(stored, place string) (string, SecretState, error) {
	if !strings.HasPrefix(stored, "enc:") {
		return stored, SecretPlaintext, nil
	}
	if secret, ok := strings.CutPrefix(stored, escapedPrefix); ok {
		return secret, SecretPlaintext, nil
	}
	if k.Current == nil {
		return "", 0, errors.New("it is encrypted and ARTEX_CREDENTIAL_KEY is not set")
	}
	if strings.HasPrefix(stored, boundPrefix) {
		return k.openBound(stored, place)
	}
	sealed := strings.TrimPrefix(stored, "enc:")
	if secret, err := aesGCMDecrypt(k.Current, sealed, nil); err == nil {
		return secret, SecretOldFormat, nil
	}
	if k.Previous != nil {
		if secret, err := aesGCMDecrypt(k.Previous, sealed, nil); err == nil {
			return secret, SecretPreviousKey, nil
		}
	}
	return "", 0, errors.New("it is encrypted with another key, or damaged")
}

func (k CredentialKeys) openBound(stored, place string) (string, SecretState, error) {
	m := boundSecret.FindStringSubmatch(stored)
	if m == nil {
		return "", 0, errors.New("the encrypted value is damaged")
	}
	id, sealed := m[1], m[2]
	key, state := k.Current, SecretCurrent
	switch id {
	case CredentialKeyID(k.Current):
	case CredentialKeyID(k.Previous):
		key, state = k.Previous, SecretPreviousKey
	default:
		return "", 0, fmt.Errorf("it is encrypted with another key (key id %s)", id)
	}
	secret, err := aesGCMDecrypt(key, sealed, []byte(boundPrefix+id+":"+place))
	if err != nil {
		return "", 0, errors.New("it was encrypted for another place, or damaged")
	}
	return secret, state, nil
}

func ParseCredentialKey(hexKey string) ([]byte, error) {
	return parseCredentialKey("ARTEX_CREDENTIAL_KEY", hexKey)
}
