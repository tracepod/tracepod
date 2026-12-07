package manifest

import (
	"regexp"
	"strings"
)

// ImageDigestKind says what an image digest on a StartEvent identifies
// (schema v6). Neither source the sensor reads can tell an index digest from a
// single-platform manifest digest, so the kinds name only what is known.
type ImageDigestKind string

const (
	// ImageDigestIndexOrManifest is the registry digest the image reference
	// resolved to when the runtime pulled it: the image index digest for a
	// multi-platform image, else the manifest digest. A consumer that knows a
	// platform manifest digest compares it directly first, then resolves this
	// digest as an index for its platform.
	ImageDigestIndexOrManifest ImageDigestKind = "index-or-manifest"

	// ImageDigestConfig is the digest of the image config blob (the
	// node-local image ID). It is platform-specific, but it is not a registry
	// manifest digest: a consumer matches it against the config descriptor of
	// a manifest it already knows.
	ImageDigestConfig ImageDigestKind = "config"
)

// Valid reports whether k is one of the defined kinds.
func (k ImageDigestKind) Valid() bool {
	return k == ImageDigestIndexOrManifest || k == ImageDigestConfig
}

var sha256DigestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// NormalizeImageDigest returns the bare "sha256:<64 hex>" form of an image
// digest as runtimes and Kubernetes report it: "sha256:<hex>",
// "repo@sha256:<hex>" or "docker-pullable://repo@sha256:<hex>". ok is false
// for anything else (other algorithms, truncated or upper-case hex, empty),
// so a malformed value is never written to a profile.
func NormalizeImageDigest(s string) (digest string, ok bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "docker-pullable://")
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if !sha256DigestRE.MatchString(s) {
		return "", false
	}
	return s, true
}
