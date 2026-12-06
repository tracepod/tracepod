package manifest_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/tracepod/tracepod/manifest"
)

const (
	hexA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hexB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func TestNormalizeImageDigest(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"sha256:" + hexA, "sha256:" + hexA, true},
		{"  sha256:" + hexA + "\n", "sha256:" + hexA, true},
		{"docker.io/library/nginx@sha256:" + hexA, "sha256:" + hexA, true},
		{"docker-pullable://nginx@sha256:" + hexA, "sha256:" + hexA, true},
		{"localhost:5000/a/b@sha256:" + hexA, "sha256:" + hexA, true},
		{"", "", false},
		{"nginx:1.25", "", false},
		{"sha256:" + hexA[:63], "", false},                             // truncated
		{"sha256:" + strings.ToUpper(hexA), "", false},                 // upper-case hex
		{"sha512:" + hexA + hexA, "", false},                           // other algorithm
		{"nginx@sha256:" + hexA + "x", "", false},                      // trailing junk
		{"sha256:" + hexA + "@sha256:" + hexB, "sha256:" + hexB, true}, // last @ wins
	}
	for _, c := range cases {
		got, ok := manifest.NormalizeImageDigest(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("NormalizeImageDigest(%q) = (%q, %v), want (%q, %v)", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestAggregator_SetStartImageDigest(t *testing.T) {
	a := manifest.NewAggregator("ctr-1", "nginx:1.25")

	if a.SetStartImageDigest("ctr-1", "nginx:1.25", manifest.ImageDigestIndexOrManifest) {
		t.Error("malformed digest must not be recorded")
	}
	if a.SetStartImageDigest("ctr-1", "sha256:"+hexA, "platform") {
		t.Error("unknown kind must not be recorded")
	}
	if a.SetStartImageDigest("other", "sha256:"+hexA, manifest.ImageDigestIndexOrManifest) {
		t.Error("a digest for another container must not be recorded")
	}
	if s := a.Snapshot().ContainerStarts[0]; s.ImageDigest != "" || s.ImageDigestKind != "" {
		t.Fatalf("nothing valid was set, got %+v", s)
	}

	if !a.SetStartImageDigest("ctr-1", "docker.io/library/nginx@sha256:"+hexA, manifest.ImageDigestIndexOrManifest) {
		t.Fatal("valid digest not recorded")
	}
	// A recorded digest is never replaced.
	if a.SetStartImageDigest("ctr-1", "sha256:"+hexB, manifest.ImageDigestConfig) {
		t.Error("a second digest must not replace the first")
	}
	s := a.SnapshotFinal().ContainerStarts[0]
	if s.ImageDigest != "sha256:"+hexA || s.ImageDigestKind != manifest.ImageDigestIndexOrManifest {
		t.Errorf("start = %+v, want normalised digest A, kind index-or-manifest", s)
	}
}

// TestStartEvent_wireCompat: the v6 fields are omitted when unknown, so a
// start without a digest has the v5 wire shape, and a v5 document decodes to
// an empty digest.
func TestStartEvent_wireCompat(t *testing.T) {
	a := manifest.NewAggregator("ctr-1", "")
	body, err := json.Marshal(a.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "image_digest") {
		t.Errorf("unknown digest must be omitted, got %s", body)
	}

	a.SetStartImageDigest("ctr-1", "sha256:"+hexA, manifest.ImageDigestConfig)
	body, _ = json.Marshal(a.Snapshot())
	var round manifest.Manifest
	if err := json.Unmarshal(body, &round); err != nil {
		t.Fatal(err)
	}
	if s := round.ContainerStarts[0]; s.ImageDigest != "sha256:"+hexA || s.ImageDigestKind != manifest.ImageDigestConfig {
		t.Errorf("round trip lost the digest: %+v", s)
	}

	v5 := `{"schema_version":5,"container_id":"c","container_starts":[{"container_id":"c","timestamp":"2026-08-15T00:00:00Z"}]}`
	var old manifest.Manifest
	if err := json.Unmarshal([]byte(v5), &old); err != nil {
		t.Fatal(err)
	}
	if s := old.ContainerStarts[0]; s.ImageDigest != "" || s.ImageDigestKind != "" {
		t.Errorf("v5 start must decode with no digest, got %+v", s)
	}
}
