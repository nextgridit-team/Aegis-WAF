package app

import (
	"errors"
	"os"
	"strconv"
	"strings"
)

// loadSecurityEventSettings reads the opt-in user-agent field setting for
// request stdout events. It is off by default because a browser string is
// identifying metadata.
func loadSecurityEventSettings(c *Config) error {
	value := strings.TrimSpace(os.Getenv("SECURITY_EVENT_USER_AGENT"))
	if value == "" {
		c.SecurityEventUserAgent = false
		return nil
	}
	enabled, err := strconv.ParseBool(value)
	if err != nil {
		return errors.New("SECURITY_EVENT_USER_AGENT must be true or false")
	}
	c.SecurityEventUserAgent = enabled
	return nil
}
