package app

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ManagementTLSMode selects how the management listener serves TLS.
type ManagementTLSMode uint8

const (
	// ManagementTLSOff serves the management listener over plaintext HTTP.
	ManagementTLSOff ManagementTLSMode = iota
	// ManagementTLSStored serves HTTPS only with a stored certificate that
	// covers the requested hostname.
	ManagementTLSStored
	// ManagementTLSAuto serves HTTPS with a stored certificate when one fits,
	// a stored encrypted self-signed certificate otherwise, and redirects
	// plaintext requests on the port to HTTPS.
	ManagementTLSAuto
)

// String returns the operator-facing MANAGEMENT_TLS value for the mode.
func (m ManagementTLSMode) String() string {
	switch m {
	case ManagementTLSStored:
		return "true"
	case ManagementTLSAuto:
		return "auto"
	default:
		return "false"
	}
}

// ParseManagementTLS parses MANAGEMENT_TLS: false or empty serves HTTP, true
// requires a stored certificate and auto adds a self-signed fallback.
func ParseManagementTLS(value string) (ManagementTLSMode, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return ManagementTLSOff, nil
	}
	if strings.EqualFold(trimmed, "auto") {
		return ManagementTLSAuto, nil
	}
	enabled, err := strconv.ParseBool(trimmed)
	if err != nil {
		return ManagementTLSOff, errors.New("MANAGEMENT_TLS must be true, false or auto")
	}
	if enabled {
		return ManagementTLSStored, nil
	}
	return ManagementTLSOff, nil
}

type Config struct {
	SnapshotCacheFile   string
	SnapshotCacheMaxAge time.Duration
	ManagementTLS       ManagementTLSMode
	// ProxyProtocol makes the public HTTP and HTTPS listeners require a PROXY
	// protocol header on every connection (deployments behind a TCP load
	// balancer). Off by default: a deployment without such a balancer would
	// have every connection refused.
	ProxyProtocol                                                            bool
	ManagedEngineMemory                                                      int64
	FeedSourceRuleLimit                                                      int
	CommunityRuleBudget                                                      int
	DatabaseURL, BootstrapSecret, KeyID, HTTPAddr, HTTPSAddr, ManagementAddr string
	Key                                                                      []byte
	PreviousKeys                                                             map[string][]byte
	Refresh                                                                  time.Duration
	FeedInterval                                                             time.Duration
	AccessSpoolDir                                                           string
	AccessSpoolMaxBytes                                                      int64
	AccessSpoolMaxAge                                                        time.Duration
	// DatabaseVolumePath is an optional folder on the database volume. When
	// set and readable, its filesystem's total and free space are sampled for
	// the storage-pressure metrics and alerts; otherwise free space stays
	// unavailable and only the database size is reported.
	DatabaseVolumePath string

	// BcryptCost overrides the administrator password-hash cost; zero means
	// the production default (12). Tests set a cheaper cost because a
	// race-enabled build on a small runner multiplies the hashing time
	// (#378); no deployment sets it. Out-of-range values fall back to 12
	// today because the field has no operator surface; if it ever gains one,
	// config validation should reject them instead.
	BcryptCost int

	// MaxOpenConnections bounds open connections across both public listeners
	// (HTTP and HTTPS) on this replica. MaxConnectionsPerAddress bounds them
	// per transport peer address, except addresses configured as trusted
	// proxies. Zero values derive the documented defaults from the container
	// memory limit and the open-file limit.
	MaxOpenConnections       int
	MaxConnectionsPerAddress int
}

func secret(name string) (string, error) {
	v, f := os.Getenv(name), os.Getenv(name+"_FILE")
	if v != "" && f != "" {
		return "", fmt.Errorf("set only %s or %s_FILE", name, name)
	}
	if f != "" {
		b, e := os.ReadFile(f)
		if e != nil {
			return "", fmt.Errorf("read %s_FILE: %w", name, e)
		}
		v = strings.TrimSpace(string(b))
	}
	return v, nil
}
func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}
func LoadConfig() (Config, error) {
	var c Config
	var e error
	if c.DatabaseURL, e = secret("DATABASE_URL"); e != nil {
		return c, e
	}
	if c.DatabaseURL == "" {
		return c, errors.New("DATABASE_URL is required")
	}
	if c.BootstrapSecret, e = secret("BOOTSTRAP_SECRET"); e != nil {
		return c, e
	}
	if len(c.BootstrapSecret) < 32 {
		return c, errors.New("BOOTSTRAP_SECRET must contain at least 32 characters")
	}
	k, e := secret("ENCRYPTION_KEY")
	if e != nil {
		return c, e
	}
	c.Key, e = base64.StdEncoding.DecodeString(k)
	if e != nil || len(c.Key) != 32 {
		return c, errors.New("ENCRYPTION_KEY must be a base64-encoded 32-byte key")
	}
	c.KeyID = env("ENCRYPTION_KEY_ID", "primary")
	previous, e := secret("ENCRYPTION_KEY_PREVIOUS")
	if e != nil {
		return c, e
	}
	if c.PreviousKeys, e = parsePreviousKeys(previous, c.KeyID); e != nil {
		return c, e
	}
	c.HTTPAddr = env("HTTP_ADDR", ":8080")
	c.HTTPSAddr = env("HTTPS_ADDR", ":8443")
	c.ManagementAddr = env("MANAGEMENT_ADDR", ":9090")
	c.ManagementTLS, e = ParseManagementTLS(env("MANAGEMENT_TLS", "false"))
	if e != nil {
		return c, e
	}
	c.ProxyProtocol, e = strconv.ParseBool(env("PROXY_PROTOCOL", "false"))
	if e != nil {
		return c, errors.New("PROXY_PROTOCOL must be true or false")
	}
	c.ManagedEngineMemory, e = strconv.ParseInt(env("MANAGED_ENGINE_MEMORY", strconv.FormatInt(defaultManagedEngineMemory, 10)), 10, 64)
	if e != nil || c.ManagedEngineMemory < minManagedEngineMemory || c.ManagedEngineMemory > maxManagedEngineMemory {
		return c, fmt.Errorf("MANAGED_ENGINE_MEMORY must be between %d and %d bytes", minManagedEngineMemory, maxManagedEngineMemory)
	}
	c.MaxOpenConnections, c.MaxConnectionsPerAddress, e = parseConnectionLimitEnv()
	if e != nil {
		return c, e
	}
	c.FeedSourceRuleLimit, e = strconv.Atoi(env("RULE_FEED_SOURCE_LIMIT", strconv.Itoa(defaultFeedSourceRuleLimit)))
	if e != nil || c.FeedSourceRuleLimit < 1 || c.FeedSourceRuleLimit > maxPackedCatalogueRules {
		return c, fmt.Errorf("RULE_FEED_SOURCE_LIMIT must be between 1 and %d", maxPackedCatalogueRules)
	}
	c.CommunityRuleBudget, e = strconv.Atoi(env("COMMUNITY_RULE_BUDGET", strconv.Itoa(defaultCommunityRuleBudget)))
	if e != nil || c.CommunityRuleBudget < 1 || c.CommunityRuleBudget > maxCommunityRuleBudget {
		return c, fmt.Errorf("COMMUNITY_RULE_BUDGET must be between 1 and %d", maxCommunityRuleBudget)
	}
	c.AccessSpoolDir = env("ACCESS_SPOOL_DIR", "")
	c.AccessSpoolMaxBytes, e = strconv.ParseInt(env("ACCESS_SPOOL_MAX_BYTES", strconv.FormatInt(64<<20, 10)), 10, 64)
	if e != nil || c.AccessSpoolMaxBytes < 1<<20 || c.AccessSpoolMaxBytes > 1<<30 {
		return c, errors.New("ACCESS_SPOOL_MAX_BYTES must be between 1048576 and 1073741824 bytes")
	}
	c.AccessSpoolMaxAge, e = time.ParseDuration(env("ACCESS_SPOOL_MAX_AGE", "24h"))
	if e != nil || c.AccessSpoolMaxAge < time.Minute || c.AccessSpoolMaxAge > 7*24*time.Hour {
		return c, errors.New("ACCESS_SPOOL_MAX_AGE must be between 1m and 168h")
	}
	if c.AccessSpoolDir != "" && !filepath.IsAbs(c.AccessSpoolDir) {
		return c, errors.New("ACCESS_SPOOL_DIR must be an absolute path")
	}
	c.DatabaseVolumePath = env("DATABASE_VOLUME_PATH", "")
	if c.DatabaseVolumePath != "" && !filepath.IsAbs(c.DatabaseVolumePath) {
		return c, errors.New("DATABASE_VOLUME_PATH must be an absolute path")
	}
	c.SnapshotCacheFile = env("SNAPSHOT_CACHE_FILE", "")
	c.SnapshotCacheMaxAge, e = time.ParseDuration(env("SNAPSHOT_CACHE_MAX_AGE", "24h"))
	if e != nil || c.SnapshotCacheMaxAge <= 0 || c.SnapshotCacheMaxAge > 7*24*time.Hour {
		return c, errors.New("SNAPSHOT_CACHE_MAX_AGE must be positive and at most 168h")
	}
	if c.SnapshotCacheFile != "" && !filepath.IsAbs(c.SnapshotCacheFile) {
		return c, errors.New("SNAPSHOT_CACHE_FILE must be an absolute path")
	}
	if c.SnapshotCacheFile != "" {
		for _, name := range []string{"DATABASE_URL_FILE", "ENCRYPTION_KEY_FILE", "ENCRYPTION_KEY_PREVIOUS_FILE", "BOOTSTRAP_SECRET_FILE"} {
			if source := os.Getenv(name); source != "" {
				absolute, _ := filepath.Abs(source)
				if filepath.Clean(absolute) == filepath.Clean(c.SnapshotCacheFile) {
					return c, errors.New("snapshot cache must not overwrite bootstrap secret files")
				}
			}
		}
	}
	c.Refresh = 2 * time.Second
	return c, nil
}

// ManagementPlaintextNonLoopback reports whether the management plane serves
// plaintext HTTP on a bind reachable from other interfaces: administrator
// credentials at login, session tokens and MCP bearer keys then cross the
// network unencrypted. Operators should enable MANAGEMENT_TLS or keep the
// management listener on a loopback bind or behind a TLS-terminating proxy.
func (c Config) ManagementPlaintextNonLoopback() bool {
	if c.ManagementTLS != ManagementTLSOff {
		return false
	}
	host, _, e := net.SplitHostPort(c.ManagementAddr)
	if e != nil {
		return true
	}
	if host == "" {
		return true
	}
	if host == "localhost" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return !ip.IsLoopback()
	}
	return true
}
func seal(key []byte, aad string, plaintext []byte) ([]byte, error) {
	b, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	a, e := cipher.NewGCM(b)
	if e != nil {
		return nil, e
	}
	n := make([]byte, a.NonceSize())
	if _, e = rand.Read(n); e != nil {
		return nil, e
	}
	return a.Seal(n, n, plaintext, []byte(aad)), nil
}
func open(key []byte, aad string, ciphertext []byte) ([]byte, error) {
	b, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	a, e := cipher.NewGCM(b)
	if e != nil {
		return nil, e
	}
	if len(ciphertext) < a.NonceSize() {
		return nil, errors.New("invalid encrypted material")
	}
	return a.Open(nil, ciphertext[:a.NonceSize()], ciphertext[a.NonceSize():], []byte(aad))
}
func token() string {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
