package vault

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	vaultMagic      = "KCV1"
	saltLen         = 16
	nonceLen        = 12
	pbkdf2Iter      = 600_000
	keyLen          = 32
	keychainService = "keycage-vault"
	keychainAccount = "default"
)

// SecretEntry stores a sealed secret value and optional custom host allowlist.
type SecretEntry struct {
	Value string   `json:"value"`
	Hosts []string `json:"hosts,omitempty"`
}

// Vault holds decrypted secrets in memory. Call Zero() when done.
type Vault struct {
	Entries map[string]SecretEntry `json:"entries"`
}

// New returns an empty initialized Vault.
func New() *Vault {
	return &Vault{Entries: make(map[string]SecretEntry)}
}

// DefaultPath returns ~/.config/keycage/vault.kcv.
func DefaultPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".keycage.kcv"
	}
	return filepath.Join(home, ".config", "keycage", "vault.kcv")
}

// ZeroBytes overwrites sensitive byte slices in memory.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// pbkdf2SHA256 implements RFC 2898 PBKDF2-HMAC-SHA256 using only Go stdlib.
func pbkdf2SHA256(password, salt []byte, iter, dkLen int) []byte {
	hashLen := sha256.Size
	numBlocks := (dkLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, numBlocks*hashLen)
	var blockBuf [4]byte
	for block := 1; block <= numBlocks; block++ {
		binary.BigEndian.PutUint32(blockBuf[:], uint32(block))
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		mac.Write(blockBuf[:])
		u := mac.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iter; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:dkLen]
}

// Encrypt serializes and encrypts the vault using PBKDF2-HMAC-SHA256 + AES-256-GCM.
// Wire format: "KCV1" (4) || iter (4 BE) || salt (16) || nonce (12) || ciphertext+tag.
func Encrypt(v *Vault, passphrase []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("passphrase must not be empty")
	}
	plain, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(plain)

	salt := make([]byte, saltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	key := pbkdf2SHA256(passphrase, salt, pbkdf2Iter, keyLen)
	defer ZeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	header := make([]byte, 0, 4+4+saltLen+nonceLen)
	header = append(header, vaultMagic...)
	var iterBuf [4]byte
	binary.BigEndian.PutUint32(iterBuf[:], uint32(pbkdf2Iter))
	header = append(header, iterBuf[:]...)
	header = append(header, salt...)
	header = append(header, nonce...)

	// Authenticate the entire header as GCM AAD so magic/iter/salt tampering fails verification.
	ct := gcm.Seal(nil, nonce, plain, header)
	out := make([]byte, 0, len(header)+len(ct))
	out = append(out, header...)
	out = append(out, ct...)
	return out, nil
}

// Decrypt verifies header AAD and decrypts a KCV1 vault payload.
func Decrypt(data, passphrase []byte) (*Vault, error) {
	minLen := 4 + 4 + saltLen + nonceLen + 16
	if len(data) < minLen {
		return nil, errors.New("vault data truncated or invalid")
	}
	if string(data[:4]) != vaultMagic {
		return nil, fmt.Errorf("unsupported vault header %q", string(data[:4]))
	}
	iter := int(binary.BigEndian.Uint32(data[4:8]))
	if iter < 10_000 || iter > 10_000_000 {
		return nil, fmt.Errorf("invalid PBKDF2 iteration count: %d", iter)
	}
	salt := data[8 : 8+saltLen]
	nonce := data[8+saltLen : 8+saltLen+nonceLen]
	header := data[:8+saltLen+nonceLen]
	ct := data[8+saltLen+nonceLen:]

	key := pbkdf2SHA256(passphrase, salt, iter, keyLen)
	defer ZeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, ct, header)
	if err != nil {
		return nil, errors.New("vault authentication failed (wrong passphrase or tampered file)")
	}
	defer ZeroBytes(plain)

	v := New()
	if err := json.Unmarshal(plain, v); err != nil {
		return nil, fmt.Errorf("vault JSON corrupt: %w", err)
	}
	if v.Entries == nil {
		v.Entries = make(map[string]SecretEntry)
	}
	return v, nil
}

// SaveFile atomically writes an encrypted vault with mode 0600.
func SaveFile(path string, v *Vault, passphrase []byte) error {
	blob, err := Encrypt(v, passphrase)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".keycage-vault-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.Write(blob); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, path)
}

// LoadFile reads and decrypts a vault file from disk.
func LoadFile(path string, passphrase []byte) (*Vault, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Decrypt(data, passphrase)
}

// ResolvePassphrase resolves the vault passphrase from KEYCAGE_PASSPHRASE or OS Keychain.
func ResolvePassphrase(createIfMissing bool) ([]byte, error) {
	if p := os.Getenv("KEYCAGE_PASSPHRASE"); p != "" {
		return []byte(p), nil
	}
	if runtime.GOOS == "darwin" {
		out, err := exec.Command("security", "find-generic-password", "-s", keychainService, "-a", keychainAccount, "-w").Output()
		if err == nil {
			pw := bytes.TrimSpace(out)
			if len(pw) > 0 {
				return pw, nil
			}
		}
		if createIfMissing {
			raw := make([]byte, 32)
			if _, err := io.ReadFull(rand.Reader, raw); err != nil {
				return nil, err
			}
			pw := fmt.Sprintf("%x", raw)
			ZeroBytes(raw)
			cmd := exec.Command("security", "add-generic-password", "-U", "-s", keychainService, "-a", keychainAccount, "-w", pw)
			if err := cmd.Run(); err == nil {
				return []byte(pw), nil
			}
		}
	}
	return nil, errors.New("no passphrase available: set KEYCAGE_PASSPHRASE (or use macOS Keychain)")
}

// LoadEnvFile parses a standard .env file into a key->value map.
func LoadEnvFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseEnv(f)
}

// ParseEnv parses .env content from any io.Reader.
func ParseEnv(r io.Reader) (map[string]string, error) {
	res := make(map[string]string)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			quote := val[0]
			val = val[1 : len(val)-1]
			if quote == '"' {
				val = strings.NewReplacer(`\n`, "\n", `\r`, "\r", `\t`, "\t", `\"`, `"`, `\\`, `\`).Replace(val)
			}
		} else {
			if idx := strings.Index(val, " #"); idx >= 0 {
				val = strings.TrimSpace(val[:idx])
			}
		}
		if key != "" && val != "" {
			res[key] = val
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return res, nil
}
