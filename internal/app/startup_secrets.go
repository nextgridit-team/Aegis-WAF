package app

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	defaultConfigDir          = "/config"
	configEncryptionKeyFile   = "encryption_key"
	configBootstrapSecretFile = "bootstrap_secret"
	secretFileMode            = 0o600
	startupDatabaseTimeout    = 10 * time.Second
)

// existingDir returns dir only when it is an existing directory. A missing
// /config keeps the deployment's original behaviour: secrets must come from
// the environment.
func existingDir(dir string) string {
	if dir == "" {
		return ""
	}
	info, e := os.Stat(dir)
	if e != nil || !info.IsDir() {
		return ""
	}
	return dir
}

// loadConfigSecret reads the operator's environment value first; only when it
// is unset does an existing /config file supply the value. Empty values count
// as not set.
func loadConfigSecret(envName, configDir, fileName string) (string, error) {
	value, e := secret(envName)
	if e != nil {
		return "", e
	}
	if strings.TrimSpace(value) != "" {
		return value, nil
	}
	value, e = readConfigSecretFile(configDir, fileName)
	if e != nil {
		return "", e
	}
	return value, nil
}

func readConfigSecretFile(configDir, fileName string) (string, error) {
	if configDir == "" {
		return "", nil
	}
	path := filepath.Join(configDir, fileName)
	b, e := os.ReadFile(path) //nolint:gosec // G304,G703: operator-mounted /config path, not request-derived
	if errors.Is(e, os.ErrNotExist) {
		return "", nil
	}
	if e != nil {
		return "", fmt.Errorf("read %s: %w", path, e)
	}
	return strings.TrimSpace(string(b)), nil
}

func decodeEncryptionKey(text string) ([]byte, error) {
	key, e := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
	if e != nil || len(key) != 32 {
		return nil, errors.New("ENCRYPTION_KEY must be a base64-encoded 32-byte key")
	}
	return key, nil
}

func newEncryptionKey() ([]byte, error) {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		return nil, fmt.Errorf("generate encryption key: %w", e)
	}
	return []byte(base64.StdEncoding.EncodeToString(b)), nil
}

func newBootstrapSecret() ([]byte, error) {
	b := make([]byte, 48)
	if _, e := rand.Read(b); e != nil {
		return nil, fmt.Errorf("generate setup code: %w", e)
	}
	return []byte(base64.RawURLEncoding.EncodeToString(b)), nil
}

// ensureConfigSecretFile returns the existing file's value, or creates the
// file with generated content readable only by the current user. Creation is
// atomic so two replicas starting together agree on one value.
func ensureConfigSecretFile(configDir, fileName string, generate func() ([]byte, error)) (string, error) {
	if existing, e := readConfigSecretFile(configDir, fileName); e != nil {
		return "", e
	} else if existing != "" {
		return existing, nil
	}
	data, e := generate()
	if e != nil {
		return "", e
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	return createConfigSecretFile(configDir, fileName, data)
}

func createConfigSecretFile(configDir, fileName string, data []byte) (string, error) {
	final := filepath.Join(configDir, fileName)
	tmp, e := os.CreateTemp(configDir, "."+fileName+"-*")
	if e != nil {
		return "", fmt.Errorf("create %s in %s: %w", fileName, configDir, e)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if e = tmp.Chmod(secretFileMode); e != nil {
		return "", fmt.Errorf("protect %s in %s: %w", fileName, configDir, closeFailedSecretTemp(tmp, e))
	}
	if _, e = tmp.Write(data); e != nil {
		return "", fmt.Errorf("write %s in %s: %w", fileName, configDir, closeFailedSecretTemp(tmp, e))
	}
	if e = tmp.Sync(); e != nil {
		return "", fmt.Errorf("flush %s in %s: %w", fileName, configDir, closeFailedSecretTemp(tmp, e))
	}
	if e = tmp.Close(); e != nil {
		return "", fmt.Errorf("close %s in %s: %w", fileName, configDir, e)
	}
	linkErr := os.Link(tmpName, final)
	if linkErr == nil {
		return strings.TrimSpace(string(data)), nil
	}
	if errors.Is(linkErr, os.ErrExist) {
		return waitForConfigSecretFile(configDir, fileName)
	}
	// Some volume drivers do not support hard links. Create exclusively
	// instead; readers wait briefly for a complete value on this path.
	return createConfigSecretExclusive(configDir, fileName, data)
}

func closeFailedSecretTemp(tmp *os.File, cause error) error {
	if closeErr := tmp.Close(); closeErr != nil {
		return errors.Join(cause, closeErr)
	}
	return cause
}

func createConfigSecretExclusive(configDir, fileName string, data []byte) (string, error) {
	final := filepath.Join(configDir, fileName)
	f, e := os.OpenFile(final, os.O_WRONLY|os.O_CREATE|os.O_EXCL, secretFileMode) //nolint:gosec // G304,G703: operator-mounted /config path, not request-derived
	if errors.Is(e, os.ErrExist) {
		return waitForConfigSecretFile(configDir, fileName)
	}
	if e != nil {
		return "", fmt.Errorf("create %s in %s: %w", fileName, configDir, e)
	}
	if e = f.Chmod(secretFileMode); e != nil {
		return "", fmt.Errorf("protect %s in %s: %w", fileName, configDir, closeFailedSecretTemp(f, e))
	}
	if _, e = f.Write(data); e != nil {
		return "", fmt.Errorf("write %s in %s: %w", fileName, configDir, closeFailedSecretTemp(f, e))
	}
	if e = f.Sync(); e != nil {
		return "", fmt.Errorf("flush %s in %s: %w", fileName, configDir, closeFailedSecretTemp(f, e))
	}
	if e = f.Close(); e != nil {
		return "", fmt.Errorf("close %s in %s: %w", fileName, configDir, e)
	}
	return strings.TrimSpace(string(data)), nil
}

// waitForConfigSecretFile waits for the file another replica just created to
// contain a complete value. The wait is bounded so a genuinely empty file is
// reported instead of hanging startup.
func waitForConfigSecretFile(configDir, fileName string) (string, error) {
	for i := 0; i < 50; i++ {
		value, e := readConfigSecretFile(configDir, fileName)
		if e != nil {
			return "", e
		}
		if value != "" {
			return value, nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return "", fmt.Errorf("%s in %s is empty; remove it and restart", fileName, configDir)
}

// PrepareStartupSecrets completes the deployment's first-start secrets. With
// a writable /config it creates a missing encryption key and setup code there.
// Operator-supplied values already loaded into cfg win and are not rewritten.
// A database that already holds encrypted data never gets a new key: a missing
// or wrong key stops startup with a clear message instead.
func PrepareStartupSecrets(ctx context.Context, cfg *Config) error {
	if cfg == nil {
		return errors.New("missing configuration")
	}
	checkCtx, cancel := context.WithTimeout(ctx, startupDatabaseTimeout)
	defer cancel()
	pool, e := connectForStartup(checkCtx, *cfg)
	if e != nil || pool == nil {
		return e
	}
	defer pool.Close()
	return resolveStartupSecrets(checkCtx, cfg, pool)
}

// connectForStartup reaches PostgreSQL for the startup check. An unreachable
// server keeps the existing outage-start behaviour when both secrets are
// already configured; a wrong password, missing database or any failure while
// secrets are still pending stops startup with a plain-language message.
func connectForStartup(ctx context.Context, cfg Config) (*pgxpool.Pool, error) {
	pool, e := openBootstrapPool(ctx, cfg)
	if e == nil {
		return pool, nil
	}
	message := databaseErrorMessage(cfg, e)
	pending := len(cfg.Key) == 0 || cfg.BootstrapSecret == ""
	if pending || !isUnreachableDatabaseError(e) {
		return nil, errors.New(message)
	}
	slog.Warn(message)
	return nil, nil
}

func resolveStartupSecrets(ctx context.Context, cfg *Config, pool *pgxpool.Pool) error {
	hasSealed, counts, e := sealedDataExists(ctx, pool)
	if e != nil {
		return fmt.Errorf("check database for encrypted data: %w", e)
	}
	if len(cfg.Key) == 0 {
		if e = adoptExistingKeyFile(cfg); e != nil {
			return e
		}
	}
	if hasSealed && len(cfg.Key) == 0 {
		return errors.New("the database already contains encrypted data but no encryption key was found in /config or the environment; restore the original encryption key with the database backup (Aegis will not create a new encryption key over existing encrypted data)")
	}
	if len(cfg.Key) > 0 {
		if e = verifySealedCounts(ctx, *cfg, pool, counts); e != nil {
			return e
		}
	}
	return writeMissingStartupSecrets(cfg)
}

func writeMissingStartupSecrets(cfg *Config) error {
	if len(cfg.Key) == 0 {
		if cfg.ConfigDir == "" {
			return errors.New("ENCRYPTION_KEY must be a base64-encoded 32-byte key")
		}
		text, e := ensureConfigSecretFile(cfg.ConfigDir, configEncryptionKeyFile, newEncryptionKey)
		if e != nil {
			return e
		}
		if cfg.Key, e = decodeEncryptionKey(text); e != nil {
			return e
		}
	}
	if cfg.BootstrapSecret != "" {
		return nil
	}
	if cfg.ConfigDir == "" {
		return errors.New("BOOTSTRAP_SECRET must contain at least 32 characters")
	}
	text, e := ensureConfigSecretFile(cfg.ConfigDir, configBootstrapSecretFile, newBootstrapSecret)
	if e != nil {
		return e
	}
	if len(text) < 32 {
		return fmt.Errorf("%s in %s must contain at least 32 characters", configBootstrapSecretFile, cfg.ConfigDir)
	}
	cfg.BootstrapSecret = text
	return nil
}

func adoptExistingKeyFile(cfg *Config) error {
	if cfg.ConfigDir == "" {
		return nil
	}
	text, e := readConfigSecretFile(cfg.ConfigDir, configEncryptionKeyFile)
	if e != nil || text == "" {
		return e
	}
	cfg.Key, e = decodeEncryptionKey(text)
	return e
}

func openBootstrapPool(ctx context.Context, cfg Config) (*pgxpool.Pool, error) {
	pc, e := pgxpool.ParseConfig(cfg.DatabaseURL)
	if e != nil {
		return nil, errors.New("invalid database URL")
	}
	pc.MaxConns = 2
	pc.ConnConfig.ConnectTimeout = 5 * time.Second
	pool, e := pgxpool.NewWithConfig(ctx, pc)
	if e != nil {
		return nil, e
	}
	if e = pool.Ping(ctx); e != nil {
		pool.Close()
		return nil, e
	}
	return pool, nil
}

// sealedKeyCounts counts sealed rows per key identifier for every table that
// stores sealed material. Tables or columns missing from an older schema hold
// no rows this build can read and count as empty.
func sealedKeyCounts(ctx context.Context, pool *pgxpool.Pool) (map[string]map[string]int64, error) {
	out := map[string]map[string]int64{}
	for _, t := range resealedTables {
		counts, e := t.count(ctx, pool)
		if e != nil {
			if isUndefinedSchemaError(e) {
				continue
			}
			return nil, fmt.Errorf("%s: %w", t.name, e)
		}
		if len(counts) > 0 {
			out[t.name] = counts
		}
	}
	return out, nil
}

func isUndefinedSchemaError(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return false
	}
	return pgErr.Code == "42P01" || pgErr.Code == "42703"
}

func verifySealedMaterial(ctx context.Context, cfg Config, pool *pgxpool.Pool) error {
	counts, e := sealedKeyCounts(ctx, pool)
	if e != nil {
		return fmt.Errorf("read encrypted data from the database: %w", e)
	}
	return verifySealedCounts(ctx, cfg, pool, counts)
}

func verifySealedCounts(ctx context.Context, cfg Config, pool *pgxpool.Pool, counts map[string]map[string]int64) error {
	if e := verifySealedKeyIDs(cfg, counts); e != nil {
		return e
	}
	return verifySealedRows(ctx, cfg, pool, counts)
}

func verifySealedKeyIDs(cfg Config, counts map[string]map[string]int64) error {
	var parts []string
	for _, t := range resealedTables {
		for kid, n := range counts[t.name] {
			if _, e := cfg.keyFor(kid); e != nil {
				parts = append(parts, fmt.Sprintf("%s: %d row(s) on key id %q", t.name, n, kid))
			}
		}
	}
	if len(parts) == 0 {
		return nil
	}
	sort.Strings(parts)
	return fmt.Errorf("sealed material references unconfigured encryption keys; restore the key in ENCRYPTION_KEY_PREVIOUS or remove the rows: %s", strings.Join(parts, "; "))
}

// verifySealedRows opens one stored value under each configured key
// identifier. AES-GCM authentication fails when the key bytes are wrong even
// if the key identifier matches, which is how a lost key is detected before a
// replacement key silences the problem.
func verifySealedRows(ctx context.Context, cfg Config, pool *pgxpool.Pool, counts map[string]map[string]int64) error {
	for _, t := range resealedTables {
		kids := sortedKeyIDs(counts[t.name])
		for _, kid := range kids {
			rows, e := t.list(ctx, pool, listQuery{kids: []string{kid}, limit: 1})
			if e != nil {
				return fmt.Errorf("read encrypted data from %s: %w", t.name, e)
			}
			for _, row := range rows {
				sealingKey, e := cfg.keyFor(row.kid)
				if e != nil {
					return errors.New("unknown encryption key identifier")
				}
				plain, e := open(sealingKey, row.kid+row.suffix, row.cipher)
				if e != nil {
					return fmt.Errorf("the database contains encrypted data in %s that cannot be read with the configured encryption key; restore the original encryption key with the database backup (Aegis will not start with a different key)", t.name)
				}
				clear(plain)
			}
		}
	}
	return nil
}

func sortedKeyIDs(kids map[string]int64) []string {
	out := make([]string, 0, len(kids))
	for kid := range kids {
		out = append(out, kid)
	}
	sort.Strings(out)
	return out
}
