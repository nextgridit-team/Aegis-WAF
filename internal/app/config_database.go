package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// databaseSeparateSettings lists the environment variables that make up the
// separate database form. DATABASE_PASSWORD_FILE is included so the two-form
// check sees every spelling an operator can use.
var databaseSeparateSettings = []string{
	"DATABASE_HOST",
	"DATABASE_PORT",
	"DATABASE_NAME",
	"DATABASE_USER",
	"DATABASE_PASSWORD",
	"DATABASE_PASSWORD_FILE",
}

// loadDatabaseURL resolves the PostgreSQL connection string from either
// DATABASE_URL (or DATABASE_URL_FILE) or the separate DATABASE_* settings.
// Empty settings count as not set, the two forms cannot be mixed, and the
// password is taken literally so any character survives URL encoding.
func loadDatabaseURL() (string, error) {
	urlSet := strings.TrimSpace(os.Getenv("DATABASE_URL")) != "" || strings.TrimSpace(os.Getenv("DATABASE_URL_FILE")) != ""
	separateSet := false
	for _, name := range databaseSeparateSettings {
		value := os.Getenv(name)
		if name == "DATABASE_PASSWORD" {
			separateSet = value != ""
		} else {
			separateSet = strings.TrimSpace(value) != ""
		}
		if separateSet {
			break
		}
	}
	if urlSet && separateSet {
		return "", errors.New("set either DATABASE_URL (or DATABASE_URL_FILE) or the separate DATABASE_HOST, DATABASE_PORT, DATABASE_NAME, DATABASE_USER and DATABASE_PASSWORD settings, not both")
	}
	if !urlSet && !separateSet {
		return "", errors.New("DATABASE_URL or the separate DATABASE_HOST, DATABASE_PORT, DATABASE_NAME, DATABASE_USER and DATABASE_PASSWORD settings are required")
	}
	if urlSet {
		return loadDatabaseURLSetting()
	}
	return loadSeparateDatabaseURL()
}

func loadDatabaseURLSetting() (string, error) {
	value, e := secret("DATABASE_URL")
	if e != nil {
		return "", e
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("DATABASE_URL (or DATABASE_URL_FILE) is empty; set DATABASE_URL or the separate DATABASE_* settings")
	}
	return value, nil
}

func loadSeparateDatabaseURL() (string, error) {
	host := strings.TrimSpace(os.Getenv("DATABASE_HOST"))
	port := strings.TrimSpace(os.Getenv("DATABASE_PORT"))
	if port == "" {
		port = "5432"
	}
	name := strings.TrimSpace(os.Getenv("DATABASE_NAME"))
	user := strings.TrimSpace(os.Getenv("DATABASE_USER"))
	password, e := databasePassword()
	if e != nil {
		return "", e
	}
	var missing []string
	for _, pair := range []struct{ name, value string }{
		{"DATABASE_HOST", host},
		{"DATABASE_NAME", name},
		{"DATABASE_USER", user},
		{"DATABASE_PASSWORD", password},
	} {
		if pair.value == "" {
			missing = append(missing, pair.name)
		}
	}
	if len(missing) > 0 {
		return "", fmt.Errorf("%s must be set when DATABASE_URL is not used", strings.Join(missing, ", "))
	}
	number, e := strconv.Atoi(port)
	if e != nil || number < 1 || number > 65535 {
		return "", errors.New("DATABASE_PORT must be a number between 1 and 65535")
	}
	u := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(user, password),
		Host:     net.JoinHostPort(host, port),
		Path:     "/" + name,
		RawQuery: "sslmode=disable",
	}
	return u.String(), nil
}

// databasePassword reads DATABASE_PASSWORD or DATABASE_PASSWORD_FILE. A file
// value loses only its trailing line ending so every other character,
// including spaces and URL punctuation, stays part of the password.
func databasePassword() (string, error) {
	value := os.Getenv("DATABASE_PASSWORD")
	file := os.Getenv("DATABASE_PASSWORD_FILE")
	if value != "" && file != "" {
		return "", errors.New("set only DATABASE_PASSWORD or DATABASE_PASSWORD_FILE")
	}
	if file == "" {
		return value, nil
	}
	b, e := os.ReadFile(file) //nolint:gosec // G304,G703: operator-configured password file path, not request-derived
	if e != nil {
		return "", fmt.Errorf("read DATABASE_PASSWORD_FILE: %w", e)
	}
	value = string(b)
	value = strings.TrimSuffix(value, "\n")
	value = strings.TrimSuffix(value, "\r")
	return value, nil
}

// databaseDisplay returns the non-secret parts of the connection for operator
// messages: host:port, user and database name.
func databaseDisplay(cfg Config) (hostPort, user, name string) {
	u, e := url.Parse(cfg.DatabaseURL)
	if e != nil {
		return "the configured address", "", ""
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "5432"
	}
	hostPort = net.JoinHostPort(host, port)
	user = u.User.Username()
	name = strings.TrimPrefix(u.Path, "/")
	if decoded, e := url.PathUnescape(name); e == nil {
		name = decoded
	}
	return hostPort, user, name
}

// databaseErrorMessage turns a connection or authentication failure into one
// sentence a beginner can act on, without the password or connection string.
func databaseErrorMessage(cfg Config, err error) string {
	hostPort, user, name := databaseDisplay(cfg)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "28P01":
			return fmt.Sprintf("PostgreSQL refused the password for user %q. Check DATABASE_PASSWORD or DATABASE_PASSWORD_FILE.", user)
		case "28000":
			return fmt.Sprintf("PostgreSQL rejected the login for user %q. Check DATABASE_USER and DATABASE_PASSWORD or DATABASE_PASSWORD_FILE.", user)
		case "3D000":
			return fmt.Sprintf("PostgreSQL database %q does not exist. Create it or check DATABASE_NAME.", name)
		}
	}
	if isUnreachableDatabaseError(err) {
		return fmt.Sprintf("Cannot reach the PostgreSQL server at %s. Check DATABASE_HOST and DATABASE_PORT and that PostgreSQL is running.", hostPort)
	}
	return "Cannot connect to PostgreSQL. Check the database settings and that PostgreSQL is running."
}

// databaseFailureReason keeps application errors (for example a key that
// cannot decrypt stored material) in their own words, while connection,
// password and missing-database failures use the plain-language message.
func databaseFailureReason(cfg Config, err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "28P01", "28000", "3D000":
			return databaseErrorMessage(cfg, err)
		}
	}
	if isUnreachableDatabaseError(err) {
		return databaseErrorMessage(cfg, err)
	}
	return err.Error()
}

func isUnreachableDatabaseError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	message := strings.ToLower(err.Error())
	for _, marker := range []string{"connection refused", "no such host", "network is unreachable", "no route to host", "i/o timeout", "dial error"} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

// sealedDataExists reports whether any sealed table already holds encrypted
// rows, without reading the ciphertext. Older schemas without a table or
// column that stores sealed material are treated as having none.
func sealedDataExists(ctx context.Context, pool *pgxpool.Pool) (bool, map[string]map[string]int64, error) {
	counts, e := sealedKeyCounts(ctx, pool)
	if e != nil {
		return false, nil, e
	}
	for _, kids := range counts {
		for _, n := range kids {
			if n > 0 {
				return true, counts, nil
			}
		}
	}
	return false, counts, nil
}
