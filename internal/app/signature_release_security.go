package app

import "github.com/corazawaf/coraza-coreruleset/crs/v4"

// crsReleaseSecurity records which bundled OWASP CRS releases contain
// security fixes, from the upstream release notes. It is consulted only when
// a policy uses an older bundled set, so the notice can say whether moving to
// the bundled version includes security fixes. Update this table whenever the
// bundled coraza-coreruleset module changes; the regression test pins the
// bundled version to an entry.
var crsReleaseSecurity = map[string]bool{
	"v4.30.0": false,
	"v4.31.0": false,
	"v4.32.0": true, // GHSA-c45g-2f24-mj29, GHSA-96g6-4x2c-2fhw, GHSA-xf3w-pvhr-9rj8 and others
}

// bundledCRSVersion is the version of the CRS module compiled into this build.
func bundledCRSVersion() string { return crs.Version }
