//go:build linux

package container_test

import (
	"strings"
	"testing"

	"github.com/containerd/nri/pkg/api"

	"github.com/tracepod/tracepod/internal/container"
	"github.com/tracepod/tracepod/manifest"
)

// TestPlugin_StartInfoImageDigest: the start carries the image digest the
// runtime reports over NRI (schema v6): the registry digest first, else the
// config digest, and nothing when the runtime reports none or a malformed one.
func TestPlugin_StartInfoImageDigest(t *testing.T) {
	idx := "sha256:" + strings.Repeat("a", 64)
	cfg := "sha256:" + strings.Repeat("c", 64)
	cases := []struct {
		name     string
		image    *api.Image
		wantD    string
		wantKind manifest.ImageDigestKind
	}{
		{"no image (older runtime)", nil, "", ""},
		{"registry digest", &api.Image{Name: "docker.io/library/nginx:1.25", Digest: idx, ConfigDigest: cfg}, idx, manifest.ImageDigestIndexOrManifest},
		{"config digest only", &api.Image{ConfigDigest: cfg}, cfg, manifest.ImageDigestConfig},
		{"malformed digest falls back to config", &api.Image{Digest: "sha256:abc", ConfigDigest: cfg}, cfg, manifest.ImageDigestConfig},
		{"nothing usable", &api.Image{Name: "nginx:1.25", Digest: "nginx:1.25"}, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var got []container.StartInfo
			p := container.NewPlugin(&mockAllower{}, func(si container.StartInfo) { got = append(got, si) }, nil)
			ctr := makeContainer("img-ctr", "/")
			ctr.Image = c.image
			ctr.Name = "app"
			createAndStart(t, p, ctr)
			if len(got) != 1 {
				t.Fatalf("onStart calls = %d, want 1", len(got))
			}
			if got[0].ImageDigest != c.wantD || got[0].ImageDigestKind != c.wantKind {
				t.Errorf("StartInfo digest = (%q, %q), want (%q, %q)",
					got[0].ImageDigest, got[0].ImageDigestKind, c.wantD, c.wantKind)
			}
			if got[0].ContainerName != ctr.Name || ctr.Name == "" {
				t.Errorf("StartInfo.ContainerName = %q, want the NRI container name %q", got[0].ContainerName, ctr.Name)
			}
		})
	}
}
