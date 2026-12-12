package manifest_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/tracepod/tracepod/manifest"
)

// TestContainerIdentity_wireCompat: the v7 fields are omitted when unknown,
// round-trip when set, and a v6 document decodes with both empty.
func TestContainerIdentity_wireCompat(t *testing.T) {
	a := manifest.NewAggregator("ctr-1", "")
	body, err := json.Marshal(a.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "container_name") || strings.Contains(string(body), "container_kind") {
		t.Errorf("unknown container identity must be omitted, got %s", body)
	}

	a.SetContainerName("app")
	a.SetContainerKind(manifest.ContainerKindInit)
	body, _ = json.Marshal(a.Snapshot())
	var round manifest.Manifest
	if err := json.Unmarshal(body, &round); err != nil {
		t.Fatal(err)
	}
	if round.ContainerName != "app" || round.ContainerKind != manifest.ContainerKindInit {
		t.Errorf("round trip lost the container identity: name=%q kind=%q", round.ContainerName, round.ContainerKind)
	}

	v6 := `{"schema_version":6,"container_id":"c","image_ref":"nginx:1.25","container_starts":[]}`
	var old manifest.Manifest
	if err := json.Unmarshal([]byte(v6), &old); err != nil {
		t.Fatal(err)
	}
	if old.ContainerName != "" || old.ContainerKind != "" {
		t.Errorf("v6 document must decode with no container identity, got %q/%q", old.ContainerName, old.ContainerKind)
	}
}

// An invalid kind is never recorded, and a later valid one replaces nothing
// it should not.
func TestAggregator_SetContainerKind_rejectsInvalid(t *testing.T) {
	a := manifest.NewAggregator("ctr-1", "")
	a.SetContainerKind("sidecar")
	if k := a.Snapshot().ContainerKind; k != "" {
		t.Errorf("invalid kind recorded: %q", k)
	}
	a.SetContainerKind(manifest.ContainerKindEphemeral)
	a.SetContainerKind("")
	if k := a.Snapshot().ContainerKind; k != manifest.ContainerKindEphemeral {
		t.Errorf("kind = %q, want ephemeral (empty must not clear it)", k)
	}
	for _, k := range []manifest.ContainerKind{manifest.ContainerKindRegular, manifest.ContainerKindInit, manifest.ContainerKindEphemeral} {
		if !k.Valid() {
			t.Errorf("%q not valid", k)
		}
	}
}
