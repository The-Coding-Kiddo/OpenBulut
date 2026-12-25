package main

import (
	"fmt"
	"os"
)

// Config holds everything the portal needs to talk to OpenStack and to serve
// HTTP. Values come from environment variables so that no credential is ever
// committed to source control.
//
// For DevStack the defaults below are almost always correct; you normally only
// need to set PORTAL_OS_AUTH_URL to point at your DevStack host.
type Config struct {
	// Listen is the address the HTTP server binds to, e.g. ":8080".
	Listen string

	// AuthURL is the Keystone v3 endpoint, e.g. "http://172.16.63.131/identity".
	AuthURL string

	// Admin credentials. The portal uses these to create projects, users and
	// quotas, and to act on a customer's behalf scoped to their project.
	// This is the only secret the portal holds.
	AdminUser     string
	AdminPassword string
	AdminProject  string
	AdminDomain   string

	// Region is the OpenStack region name. DevStack uses "RegionOne".
	Region string

	// PublicNetwork is the name of the external network that floating IPs are
	// allocated from. DevStack calls it "public".
	PublicNetwork string

	// DefaultImage and DefaultFlavor are used when an order does not specify
	// them. CirrOS is tiny and boots in seconds, which makes for a good demo.
	DefaultImage  string
	DefaultFlavor string

	// DBPath is where the portal's own SQLite database lives. It stores the
	// portal's user accounts and the mapping to Keystone projects.
	DBPath string

	// SessionSecret signs session cookies. Generate a random one in production.
	SessionSecret string
}

// LoadConfig reads configuration from the environment, applying DevStack
// friendly defaults. It returns an error only when a value has no sensible
// default and was not supplied.
func LoadConfig() (*Config, error) {
	c := &Config{
		Listen:        env("PORTAL_LISTEN", ":8080"),
		AuthURL:       env("PORTAL_OS_AUTH_URL", "http://172.16.63.131/identity"),
		AdminUser:     env("PORTAL_OS_USERNAME", "admin"),
		AdminPassword: env("PORTAL_OS_PASSWORD", "secret"),
		AdminProject:  env("PORTAL_OS_PROJECT_NAME", "admin"),
		AdminDomain:   env("PORTAL_OS_DOMAIN_NAME", "Default"),
		Region:        env("PORTAL_OS_REGION", "RegionOne"),
		PublicNetwork: env("PORTAL_PUBLIC_NETWORK", "public"),
		DefaultImage:  env("PORTAL_DEFAULT_IMAGE", "cirros-0.6.3-x86_64-disk"),
		DefaultFlavor: env("PORTAL_DEFAULT_FLAVOR", "m1.tiny"),
		DBPath:        env("PORTAL_DB_PATH", "portal.db"),
		SessionSecret: env("PORTAL_SESSION_SECRET", "dev-only-change-me"),
	}

	if c.AuthURL == "" {
		return nil, fmt.Errorf("PORTAL_OS_AUTH_URL must be set")
	}
	return c, nil
}

// env returns the environment variable named key, or def when it is unset or
// empty.
func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
