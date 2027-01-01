package app

import (
	"errors"
	"net/url"

	community "github.com/nextgridit-team/Aegis-WAF/rules/community"
)

// calmUnsignedBuildReleaseNotice explains why the official channel serves an
// unsigned release descriptor. Development builds embed the coming release
// before it is signed, so finding those exact rules on the official channel is
// a normal state rather than a failed sync.
const calmUnsignedBuildReleaseNotice = "the rules in this build are newer than the last signed release"

// errUnsignedBuildRelease marks a sync that found this build's own unsigned
// release on the official channel. Nothing is installed and the source records
// the calm notice instead of an error.
var errUnsignedBuildRelease = errors.New(calmUnsignedBuildReleaseNotice)

// bundledReleaseManifestLoader reads the release descriptor embedded in this
// build. Tests may replace it to simulate another build's embedded release.
var bundledReleaseManifestLoader = bundledReleaseManifest

// bundledReleaseManifest returns the parsed release descriptor shipped in the
// binary.
func bundledReleaseManifest() (ruleManifest, error) {
	raw, e := community.Files.ReadFile("release-v5.json")
	if e != nil {
		return ruleManifest{}, e
	}
	base, e := url.Parse(communityFeedURL)
	if e != nil {
		return ruleManifest{}, e
	}
	return parseRuleManifest(raw, base)
}

// isOwnUnsignedBuildRelease reports whether an official descriptor carries no
// signature and is exactly the unsigned release embedded in this build. The
// bundled archive is already seeded from the image, so no network install is
// attempted; every other unsigned descriptor stays a refusal.
func isOwnUnsignedBuildRelease(m ruleManifest) bool {
	if m.Signature != nil {
		return false
	}
	bundled, e := bundledReleaseManifestLoader()
	if e != nil || bundled.Signature != nil {
		return false
	}
	digest, e := manifestDigest(m)
	if e != nil {
		return false
	}
	bundledDigest, e := manifestDigest(bundled)
	return e == nil && digest == bundledDigest
}
