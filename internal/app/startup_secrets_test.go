package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

func clearStartupEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"DATABASE_URL", "DATABASE_URL_FILE",
		"DATABASE_HOST", "DATABASE_PORT", "DATABASE_NAME", "DATABASE_USER",
		"DATABASE_PASSWORD", "DATABASE_PASSWORD_FILE",
		"ENCRYPTION_KEY", "ENCRYPTION_KEY_FILE", "ENCRYPTION_KEY_ID", "ENCRYPTION_KEY_PREVIOUS",
		"BOOTSTRAP_SECRET", "BOOTSTRAP_SECRET_FILE",
	} {
		t.Setenv(name, "")
	}
}

func base64Key(t *testing.T, fill byte) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, 32))
}

func TestLoadConfigSeparateDatabaseSettings(t *testing.T) {
	clearStartupEnv(t)
	password := "p@ss:w/rd?#%&+ =![]{}'\""
	t.Setenv("DATABASE_HOST", "db.example.com")
	t.Setenv("DATABASE_NAME", "aegis_waf")
	t.Setenv("DATABASE_USER", "aegis_waf")
	t.Setenv("DATABASE_PASSWORD", password)
	t.Setenv("ENCRYPTION_KEY", base64Key(t, 1))
	t.Setenv("BOOTSTRAP_SECRET", strings.Repeat("s", 40))
	cfg, e := loadConfig("")
	if e != nil {
		t.Fatal(e)
	}
	pc, e := pgxpool.ParseConfig(cfg.DatabaseURL)
	if e != nil {
		t.Fatalf("built URL is not parsed by the driver: %v", e)
	}
	if pc.ConnConfig.Host != "db.example.com" || pc.ConnConfig.Port != 5432 || pc.ConnConfig.Database != "aegis_waf" || pc.ConnConfig.User != "aegis_waf" {
		t.Fatalf("unexpected connection settings: host=%q port=%d db=%q user=%q", pc.ConnConfig.Host, pc.ConnConfig.Port, pc.ConnConfig.Database, pc.ConnConfig.User)
	}
	if pc.ConnConfig.Password != password {
		t.Fatalf("password changed in URL encoding: got %q", pc.ConnConfig.Password)
	}
	t.Setenv("DATABASE_PORT", "5433")
	if cfg, e = loadConfig(""); e != nil {
		t.Fatal(e)
	}
	if pc, e = pgxpool.ParseConfig(cfg.DatabaseURL); e != nil || pc.ConnConfig.Port != 5433 {
		t.Fatalf("port override not applied: %v", e)
	}
	t.Setenv("DATABASE_PASSWORD_FILE", filepath.Join(t.TempDir(), "pw"))
	passwordFile := os.Getenv("DATABASE_PASSWORD_FILE")
	t.Setenv("DATABASE_PASSWORD", "")
	if e = os.WriteFile(passwordFile, []byte(password+"\n"), 0o600); e != nil {
		t.Fatal(e)
	}
	if cfg, e = loadConfig(""); e != nil {
		t.Fatal(e)
	}
	if pc, e = pgxpool.ParseConfig(cfg.DatabaseURL); e != nil || pc.ConnConfig.Password != password {
		t.Fatalf("password file value not preserved: %q %v", pc.ConnConfig.Password, e)
	}
	t.Setenv("DATABASE_PASSWORD", "another-password")
	if _, e = loadConfig(""); e == nil || !strings.Contains(e.Error(), "set only DATABASE_PASSWORD or DATABASE_PASSWORD_FILE") {
		t.Fatalf("both password forms accepted: %v", e)
	}
}

func TestLoadConfigDatabaseFormErrors(t *testing.T) {
	clearStartupEnv(t)
	t.Setenv("DATABASE_URL", "postgres://u:TopSecretPassword@db.example.com:5432/aegis?sslmode=disable")
	t.Setenv("DATABASE_HOST", "db.example.com")
	t.Setenv("ENCRYPTION_KEY", base64Key(t, 1))
	t.Setenv("BOOTSTRAP_SECRET", strings.Repeat("s", 40))
	_, e := loadConfig("")
	if e == nil || !strings.Contains(e.Error(), "not both") {
		t.Fatalf("mixing both forms: %v", e)
	}
	if strings.Contains(e.Error(), "TopSecretPassword") {
		t.Fatalf("error exposed the password: %v", e)
	}
	clearStartupEnv(t)
	t.Setenv("DATABASE_URL", "")
	t.Setenv("DATABASE_HOST", "db.example.com")
	t.Setenv("ENCRYPTION_KEY", base64Key(t, 1))
	t.Setenv("BOOTSTRAP_SECRET", strings.Repeat("s", 40))
	if _, e = loadConfig(""); e == nil || !strings.Contains(e.Error(), "DATABASE_NAME") {
		t.Fatalf("missing separate fields: %v", e)
	}
	clearStartupEnv(t)
	t.Setenv("ENCRYPTION_KEY", base64Key(t, 1))
	t.Setenv("BOOTSTRAP_SECRET", strings.Repeat("s", 40))
	if _, e = loadConfig(""); e == nil || !strings.Contains(e.Error(), "DATABASE_URL") {
		t.Fatalf("missing database settings: %v", e)
	}
	clearStartupEnv(t)
	t.Setenv("DATABASE_HOST", "db.example.com")
	t.Setenv("DATABASE_PORT", "nope")
	t.Setenv("DATABASE_NAME", "aegis")
	t.Setenv("DATABASE_USER", "aegis")
	t.Setenv("DATABASE_PASSWORD", "secret")
	t.Setenv("ENCRYPTION_KEY", base64Key(t, 1))
	t.Setenv("BOOTSTRAP_SECRET", strings.Repeat("s", 40))
	if _, e = loadConfig(""); e == nil || !strings.Contains(e.Error(), "DATABASE_PORT") {
		t.Fatalf("invalid port accepted: %v", e)
	}
	t.Setenv("DATABASE_PORT", "5432")
	t.Setenv("DATABASE_PASSWORD", "")
	t.Setenv("DATABASE_PASSWORD_FILE", "")
	if _, e = loadConfig(""); e == nil || !strings.Contains(e.Error(), "DATABASE_PASSWORD") {
		t.Fatalf("missing password accepted: %v", e)
	}
}

func TestSnapshotCacheRefusesConfigSecretPaths(t *testing.T) {
	clearStartupEnv(t)
	dir := t.TempDir()
	t.Setenv("DATABASE_URL", "postgres://u:***@db.example.com:5432/aegis?sslmode=disable")
	for _, fileName := range []string{configEncryptionKeyFile, configBootstrapSecretFile} {
		t.Setenv("SNAPSHOT_CACHE_FILE", filepath.Join(dir, fileName))
		if _, e := loadConfig(dir); e == nil || !strings.Contains(e.Error(), "snapshot cache must not overwrite") {
			t.Fatalf("cache at %s accepted: %v", fileName, e)
		}
	}
	t.Setenv("SNAPSHOT_CACHE_FILE", filepath.Join(dir, "snapshot.bin"))
	if _, e := loadConfig(dir); e != nil {
		t.Fatalf("cache beside secrets refused: %v", e)
	}
}

func TestSnapshotCacheResolvesLinkedPathSpellings(t *testing.T) {
	clearStartupEnv(t)
	dir := t.TempDir()
	linked := filepath.Join(t.TempDir(), "linked")
	if e := os.Symlink(dir, linked); e != nil {
		t.Fatal(e)
	}
	chained := filepath.Join(t.TempDir(), "chained")
	if e := os.Symlink(linked, chained); e != nil {
		t.Fatal(e)
	}
	t.Setenv("DATABASE_URL", "postgres://u:***@db.example.com:5432/aegis?sslmode=disable")
	// A first start has no config-directory files yet; a linked spelling of
	// the cache path must still name the same future file.
	t.Setenv("SNAPSHOT_CACHE_FILE", filepath.Join(linked, configEncryptionKeyFile))
	if _, e := loadConfig(dir); e == nil || !strings.Contains(e.Error(), "snapshot cache must not overwrite") {
		t.Fatalf("linked spelling of a pending config-directory file accepted: %v", e)
	}
	if e := os.WriteFile(filepath.Join(dir, configEncryptionKeyFile), []byte(base64Key(t, 4)+"\n"), 0o600); e != nil {
		t.Fatal(e)
	}
	t.Setenv("SNAPSHOT_CACHE_FILE", filepath.Join(linked, configBootstrapSecretFile))
	if _, e := loadConfig(dir); e == nil || !strings.Contains(e.Error(), "snapshot cache must not overwrite") {
		t.Fatalf("linked spelling of a present config-directory file accepted: %v", e)
	}
	// The same holds when a *_FILE setting names the file on either side of
	// the comparison.
	t.Setenv("ENCRYPTION_KEY_FILE", filepath.Join(dir, configEncryptionKeyFile))
	t.Setenv("SNAPSHOT_CACHE_FILE", filepath.Join(linked, configEncryptionKeyFile))
	if _, e := loadConfig(dir); e == nil || !strings.Contains(e.Error(), "snapshot cache must not overwrite") {
		t.Fatalf("linked cache spelling against a *_FILE setting accepted: %v", e)
	}
	t.Setenv("ENCRYPTION_KEY_FILE", filepath.Join(linked, configEncryptionKeyFile))
	t.Setenv("SNAPSHOT_CACHE_FILE", filepath.Join(dir, configEncryptionKeyFile))
	if _, e := loadConfig(dir); e == nil || !strings.Contains(e.Error(), "snapshot cache must not overwrite") {
		t.Fatalf("direct cache spelling against a linked *_FILE setting accepted: %v", e)
	}
	t.Setenv("ENCRYPTION_KEY_FILE", "")
	t.Setenv("SNAPSHOT_CACHE_FILE", filepath.Join(chained, configEncryptionKeyFile))
	if _, e := loadConfig(dir); e == nil || !strings.Contains(e.Error(), "snapshot cache must not overwrite") {
		t.Fatalf("chained linked spelling of a config-directory file accepted: %v", e)
	}
	t.Setenv("SNAPSHOT_CACHE_FILE", filepath.Join(linked, "snapshot.bin"))
	if _, e := loadConfig(dir); e != nil {
		t.Fatalf("linked spelling of an unrelated cache path refused: %v", e)
	}
}

func TestSnapshotCacheComparesFileIdentity(t *testing.T) {
	clearStartupEnv(t)
	dir := t.TempDir()
	secrets := t.TempDir()
	secretPath := filepath.Join(secrets, configEncryptionKeyFile)
	if e := os.WriteFile(secretPath, []byte(base64Key(t, 5)+"\n"), 0o600); e != nil {
		t.Fatal(e)
	}
	alias := filepath.Join(dir, configEncryptionKeyFile)
	if e := os.Link(secretPath, alias); e != nil {
		t.Skipf("filesystem does not support links between files: %v", e)
	}
	t.Setenv("DATABASE_URL", "postgres://u:***@db.example.com:5432/aegis?sslmode=disable")
	t.Setenv("BOOTSTRAP_SECRET", strings.Repeat("b", 40))
	// The cache path and the configuration directory name one file through
	// two spellings that no path resolution joins.
	t.Setenv("SNAPSHOT_CACHE_FILE", alias)
	if _, e := loadConfig(secrets); e == nil || !strings.Contains(e.Error(), "snapshot cache must not overwrite") {
		t.Fatalf("second spelling of the configuration key file accepted: %v", e)
	}
	// The same holds when a *_FILE setting names the file on either side of
	// the comparison.
	t.Setenv("ENCRYPTION_KEY_FILE", alias)
	t.Setenv("SNAPSHOT_CACHE_FILE", secretPath)
	if _, e := loadConfig(""); e == nil || !strings.Contains(e.Error(), "snapshot cache must not overwrite") {
		t.Fatalf("second spelling of a *_FILE setting accepted: %v", e)
	}
	t.Setenv("ENCRYPTION_KEY_FILE", secretPath)
	t.Setenv("SNAPSHOT_CACHE_FILE", secretPath)
	if _, e := loadConfig(""); e == nil || !strings.Contains(e.Error(), "snapshot cache must not overwrite") {
		t.Fatalf("direct spelling of a *_FILE setting accepted: %v", e)
	}
	// A different file name in the same directory keeps working, on a first
	// start and beside an existing linked file.
	t.Setenv("ENCRYPTION_KEY_FILE", "")
	t.Setenv("SNAPSHOT_CACHE_FILE", filepath.Join(dir, "snapshot.bin"))
	if _, e := loadConfig(secrets); e != nil {
		t.Fatalf("cache beside a second spelling refused: %v", e)
	}
}

func TestLoadConfigOperatorValuesWinOverConfigFiles(t *testing.T) {
	clearStartupEnv(t)
	dir := t.TempDir()
	fileKey := base64Key(t, 2)
	fileSecret := strings.Repeat("f", 40)
	if e := os.WriteFile(filepath.Join(dir, "encryption_key"), []byte(fileKey+"\n"), 0o600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, "bootstrap_secret"), []byte(fileSecret+"\n"), 0o600); e != nil {
		t.Fatal(e)
	}
	t.Setenv("DATABASE_URL", "postgres://u:***@db.example.com:5432/aegis?sslmode=disable")
	t.Setenv("ENCRYPTION_KEY", base64Key(t, 3))
	t.Setenv("BOOTSTRAP_SECRET", strings.Repeat("o", 40))
	cfg, e := loadConfig(dir)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(cfg.Key, bytes.Repeat([]byte{3}, 32)) || cfg.BootstrapSecret != strings.Repeat("o", 40) {
		t.Fatal("operator values did not win over config files")
	}
	if got, readErr := os.ReadFile(filepath.Join(dir, "encryption_key")); readErr != nil || string(got) != fileKey+"\n" {
		t.Fatal("config file was rewritten despite operator value")
	}
	t.Setenv("ENCRYPTION_KEY", "")
	t.Setenv("BOOTSTRAP_SECRET", "")
	cfg, e = loadConfig(dir)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(cfg.Key, bytes.Repeat([]byte{2}, 32)) || cfg.BootstrapSecret != fileSecret {
		t.Fatal("config files not used when operator values are unset")
	}
}

func TestLoadConfigPendingAndLegacyMissingSecret(t *testing.T) {
	clearStartupEnv(t)
	t.Setenv("DATABASE_URL", "postgres://u:***@db.example.com:5432/aegis?sslmode=disable")
	dir := t.TempDir()
	cfg, e := loadConfig(dir)
	if e != nil {
		t.Fatal(e)
	}
	if cfg.Key != nil || cfg.BootstrapSecret != "" || cfg.ConfigDir != dir {
		t.Fatal("missing secrets were not left pending for generation")
	}
	if _, e = loadConfig(""); e == nil {
		t.Fatal("missing secrets without /config must keep failing as before")
	}
}

func TestDatabaseProblemMessagesHidePassword(t *testing.T) {
	cfg := Config{DatabaseURL: "postgres://aegis_waf:SuperSecretPassword@db.example.com:5432/aegis_waf?sslmode=disable"}
	for _, tc := range []struct {
		name string
		err  error
		want []string
	}{
		{"wrong password", &pgconn.PgError{Code: "28P01", Message: "password authentication failed"}, []string{"refused the password", "aegis_waf"}},
		{"missing role", &pgconn.PgError{Code: "28000", Message: `role "aegis_waf" does not exist`}, []string{"rejected the login", "aegis_waf", "DATABASE_USER"}},
		{"missing database", &pgconn.PgError{Code: "3D000", Message: `database "aegis_waf" does not exist`}, []string{"does not exist", "aegis_waf"}},
		{"unreachable", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}, []string{"Cannot reach the PostgreSQL server", "db.example.com:5432"}},
		{"unknown", errors.New("something broke"), []string{"Cannot connect to PostgreSQL"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := databaseErrorMessage(cfg, tc.err)
			for _, want := range tc.want {
				if !strings.Contains(got, want) {
					t.Fatalf("message %q lacks %q", got, want)
				}
			}
			if strings.Contains(got, "SuperSecretPassword") {
				t.Fatalf("message exposed the password: %q", got)
			}
		})
	}
}

func TestPrepareStartupSecretsUnreachable(t *testing.T) {
	clearStartupEnv(t)
	t.Setenv("DATABASE_HOST", "127.0.0.1")
	t.Setenv("DATABASE_PORT", "1")
	t.Setenv("DATABASE_NAME", "aegis_waf")
	t.Setenv("DATABASE_USER", "aegis_waf")
	t.Setenv("DATABASE_PASSWORD", "PasswordThatMustNotLeak")
	dir := t.TempDir()
	cfg, e := loadConfig(dir)
	if e != nil {
		t.Fatal(e)
	}
	e = PrepareStartupSecrets(context.Background(), &cfg)
	if e == nil || !strings.Contains(e.Error(), "Cannot reach the PostgreSQL server") {
		t.Fatalf("missing key with unreachable database: %v", e)
	}
	if strings.Contains(e.Error(), "PasswordThatMustNotLeak") {
		t.Fatalf("error exposed the password: %v", e)
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	if len(entries) != 0 {
		t.Fatalf("unreachable database created files: %v", entries)
	}
	clearStartupEnv(t)
	t.Setenv("DATABASE_HOST", "127.0.0.1")
	t.Setenv("DATABASE_PORT", "1")
	t.Setenv("DATABASE_NAME", "aegis_waf")
	t.Setenv("DATABASE_USER", "aegis_waf")
	t.Setenv("DATABASE_PASSWORD", "PasswordThatMustNotLeak")
	t.Setenv("ENCRYPTION_KEY", base64Key(t, 1))
	t.Setenv("BOOTSTRAP_SECRET", strings.Repeat("s", 40))
	cfg, e = loadConfig(dir)
	if e != nil {
		t.Fatal(e)
	}
	if e = PrepareStartupSecrets(context.Background(), &cfg); e != nil {
		t.Fatalf("existing secrets must allow an outage-start: %v", e)
	}
}

func TestMissingDatabaseGivesFriendlyMessage(t *testing.T) {
	clearStartupEnv(t)
	raw := testDatabaseRawURL(t)
	missing, e := testDatabaseURL(raw, fmt.Sprintf("aegis_missing_%d", testSchemaSequence.Add(1)))
	if e != nil {
		t.Fatal(e)
	}
	t.Setenv("DATABASE_URL", missing)
	t.Setenv("ENCRYPTION_KEY", base64Key(t, 9))
	t.Setenv("BOOTSTRAP_SECRET", strings.Repeat("s", 40))
	cfg, e := loadConfig("")
	if e != nil {
		t.Fatal(e)
	}
	e = PrepareStartupSecrets(context.Background(), &cfg)
	if e == nil || !strings.Contains(e.Error(), "does not exist") {
		t.Fatalf("missing database message: %v", e)
	}
	if strings.Contains(e.Error(), "sslmode") || strings.Contains(e.Error(), "postgres://") {
		t.Fatalf("missing database message leaked connection details: %v", e)
	}
}

func TestFirstStartCreatesSecretsInConfigDir(t *testing.T) {
	clearStartupEnv(t)
	db := emptyTestDB(t)
	dir := t.TempDir()
	t.Setenv("DATABASE_URL", db.DatabaseURL)
	cfg, e := loadConfig(dir)
	if e != nil {
		t.Fatal(e)
	}
	if e = PrepareStartupSecrets(context.Background(), &cfg); e != nil {
		t.Fatal(e)
	}
	checkSecretFileMode(t, filepath.Join(dir, "encryption_key"))
	checkSecretFileMode(t, filepath.Join(dir, "bootstrap_secret"))
	keyText := readTrimmed(t, filepath.Join(dir, "encryption_key"))
	key, e := base64.StdEncoding.DecodeString(keyText)
	if e != nil || len(key) != 32 || !bytes.Equal(key, cfg.Key) {
		t.Fatalf("generated key invalid or unused: %v", e)
	}
	secretText := readTrimmed(t, filepath.Join(dir, "bootstrap_secret"))
	if len(secretText) < 32 || secretText != cfg.BootstrapSecret {
		t.Fatal("generated setup code invalid or unused")
	}
	if entries, e := os.ReadDir(dir); e != nil || len(entries) != 2 {
		t.Fatalf("unexpected files in config directory: %v %v", entries, e)
	}
	cfg.BcryptCost = bcrypt.MinCost
	a, e := New(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	if e = a.initialize(context.Background()); e != nil {
		t.Fatal(e)
	}
	server := httptest.NewServer(a.Management())
	defer server.Close()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	api := testAPI{t, &http.Client{Jar: jar}, server.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "a first-start setup password", "secret": secretText}, 201)
	api.call("POST", "/api/setup", map[string]string{"username": "second", "password": "another long setup password", "secret": secretText}, 409)
}

func TestRestartUsesExistingSecretsInConfigDir(t *testing.T) {
	clearStartupEnv(t)
	db := emptyTestDB(t)
	dir := t.TempDir()
	t.Setenv("DATABASE_URL", db.DatabaseURL)
	cfg, e := loadConfig(dir)
	if e != nil {
		t.Fatal(e)
	}
	if e = PrepareStartupSecrets(context.Background(), &cfg); e != nil {
		t.Fatal(e)
	}
	keyBefore := readTrimmed(t, filepath.Join(dir, "encryption_key"))
	secretBefore := readTrimmed(t, filepath.Join(dir, "bootstrap_secret"))
	a, e := New(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	if e = a.initialize(context.Background()); e != nil {
		t.Fatal(e)
	}
	seedSealedRateState(t, cfg)
	a.Close()
	cfg2, e := loadConfig(dir)
	if e != nil {
		t.Fatal(e)
	}
	if e = PrepareStartupSecrets(context.Background(), &cfg2); e != nil {
		t.Fatalf("restart with existing data and key failed: %v", e)
	}
	if !bytes.Equal(cfg2.Key, cfg.Key) || cfg2.BootstrapSecret != cfg.BootstrapSecret {
		t.Fatal("restart changed secrets")
	}
	if readTrimmed(t, filepath.Join(dir, "encryption_key")) != keyBefore || readTrimmed(t, filepath.Join(dir, "bootstrap_secret")) != secretBefore {
		t.Fatal("restart rewrote secret files")
	}
	restarted, e := New(context.Background(), cfg2)
	if e != nil {
		t.Fatal(e)
	}
	defer restarted.Close()
	if e = restarted.initialize(context.Background()); e != nil {
		t.Fatalf("restarted replica initialization failed: %v", e)
	}
}

func TestLostOrWrongKeyWithExistingDataRefuses(t *testing.T) {
	clearStartupEnv(t)
	db := emptyTestDB(t)
	dir := t.TempDir()
	t.Setenv("DATABASE_URL", db.DatabaseURL)
	cfg, e := loadConfig(dir)
	if e != nil {
		t.Fatal(e)
	}
	if e = PrepareStartupSecrets(context.Background(), &cfg); e != nil {
		t.Fatal(e)
	}
	a, e := New(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	if e = a.initialize(context.Background()); e != nil {
		t.Fatal(e)
	}
	seedSealedRateState(t, cfg)
	a.Close()
	keyPath := filepath.Join(dir, "encryption_key")
	if e = os.Remove(keyPath); e != nil {
		t.Fatal(e)
	}
	cfg2, e := loadConfig(dir)
	if e != nil {
		t.Fatal(e)
	}
	if cfg2.Key != nil {
		t.Fatal("lost key file was somehow loaded")
	}
	e = PrepareStartupSecrets(context.Background(), &cfg2)
	if e == nil || !strings.Contains(e.Error(), "already contains encrypted data") || !strings.Contains(e.Error(), "will not create") {
		t.Fatalf("lost key with existing data: %v", e)
	}
	if _, e := os.Stat(keyPath); !errors.Is(e, os.ErrNotExist) {
		t.Fatalf("a new key was created over existing encrypted data: %v", e)
	}
	wrong := base64Key(t, 77)
	if e = os.WriteFile(keyPath, []byte(wrong+"\n"), 0o600); e != nil {
		t.Fatal(e)
	}
	cfg3, e := loadConfig(dir)
	if e != nil {
		t.Fatal(e)
	}
	e = PrepareStartupSecrets(context.Background(), &cfg3)
	if e == nil || !strings.Contains(e.Error(), "cannot be read with the configured encryption key") {
		t.Fatalf("wrong key with existing data: %v", e)
	}
	if got := readTrimmed(t, keyPath); got != wrong {
		t.Fatal("wrong key file was replaced")
	}
}

func TestTwoReplicasStartTogetherShareSecrets(t *testing.T) {
	clearStartupEnv(t)
	db := emptyTestDB(t)
	dir := t.TempDir()
	t.Setenv("DATABASE_URL", db.DatabaseURL)
	first, e := loadConfig(dir)
	if e != nil {
		t.Fatal(e)
	}
	second, e := loadConfig(dir)
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, cfg := range []*Config{&first, &second} {
		wg.Add(1)
		go func(i int, cfg *Config) {
			defer wg.Done()
			errs[i] = PrepareStartupSecrets(context.Background(), cfg)
		}(i, cfg)
	}
	wg.Wait()
	for i, e := range errs {
		if e != nil {
			t.Fatalf("replica %d: %v", i, e)
		}
	}
	if !bytes.Equal(first.Key, second.Key) || first.BootstrapSecret != second.BootstrapSecret {
		t.Fatal("two replicas generated different secrets")
	}
	keyText := readTrimmed(t, filepath.Join(dir, "encryption_key"))
	if keyText != base64.StdEncoding.EncodeToString(first.Key) {
		t.Fatal("winning key file does not match replicas")
	}
	if readTrimmed(t, filepath.Join(dir, "bootstrap_secret")) != first.BootstrapSecret {
		t.Fatal("winning setup code file does not match replicas")
	}
	checkSecretFileMode(t, filepath.Join(dir, "encryption_key"))
	checkSecretFileMode(t, filepath.Join(dir, "bootstrap_secret"))
	a, e := New(context.Background(), first)
	if e != nil {
		t.Fatal(e)
	}
	b, e := New(context.Background(), second)
	if e != nil {
		a.Close()
		t.Fatal(e)
	}
	defer a.Close()
	defer b.Close()
	errs = make([]error, 2)
	for i, cfg := range []*App{a, b} {
		wg.Add(1)
		go func(i int, cfg *App) {
			defer wg.Done()
			errs[i] = cfg.initialize(context.Background())
		}(i, cfg)
	}
	wg.Wait()
	for i, e := range errs {
		if e != nil {
			t.Fatalf("replica %d initialize: %v", i, e)
		}
	}
}

func seedSealedRateState(t *testing.T, cfg Config) {
	t.Helper()
	ctx := context.Background()
	pool, e := pgxpool.New(ctx, cfg.DatabaseURL)
	if e != nil {
		t.Fatal(e)
	}
	defer pool.Close()
	cipher, e := seal(cfg.Key, cfg.KeyID+":rate-state-password", []byte("shared-state-secret"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = pool.Exec(ctx, "INSERT INTO rate_state(id,password_cipher,key_id) VALUES(true,$1,$2) ON CONFLICT (id) DO UPDATE SET password_cipher=excluded.password_cipher,key_id=excluded.key_id", cipher, cfg.KeyID); e != nil {
		t.Fatal(e)
	}
}

func checkSecretFileMode(t *testing.T, path string) {
	t.Helper()
	info, e := os.Stat(path)
	if e != nil {
		t.Fatal(e)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("%s mode = %o, want 600", path, info.Mode().Perm())
	}
}

func readTrimmed(t *testing.T, path string) string {
	t.Helper()
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	return strings.TrimSpace(string(b))
}
