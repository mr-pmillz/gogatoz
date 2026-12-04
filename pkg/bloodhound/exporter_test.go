package bloodhound

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"testing"

	"github.com/mr-pmillz/gogatoz/pkg/analyze"
	"github.com/mr-pmillz/gogatoz/pkg/enumerate"
)

func TestExportDeterministicArchive(t *testing.T) {
	var original []byte
	for iteration := range 32 {
		b := NewBuilder("https://gitlab.example")
		ids := []string{"red", "green", "blue"}
		if iteration%2 == 0 {
			slices.Reverse(ids)
		}
		for _, id := range ids {
			b.addNode(&Node{ID: id})
			b.addEdge(NewEdge(id, "group", "contains"))
		}
		var out bytes.Buffer
		if err := ExportToWriter(b, &out); err != nil {
			t.Fatal(err)
		}
		if iteration == 0 {
			original = out.Bytes()
		} else if !bytes.Equal(original, out.Bytes()) {
			t.Fatal("rebuilding the same graph changed the ZIP")
		}
	}
}

func TestExportToWriter(t *testing.T) {
	b := NewBuilder("https://gitlab.example.com")
	b.AddEnumerateResults([]enumerate.Result{
		{
			ProjectID:         1,
			ProjectPathWithNS: "team/app",
			HasCIPipeline:     true,
			Findings: []analyze.Finding{
				{ID: "SELF_HOSTED_EXPOSED", Severity: analyze.SeverityHigh, Title: "Exposed", Evidence: "tags=[shell]", JobName: "build"},
			},
			RunnerTagHits: map[string]int{"shell": 1},
		},
	})

	var buf bytes.Buffer
	if err := ExportToWriter(b, &buf); err != nil {
		t.Fatalf("ExportToWriter: %v", err)
	}

	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}

	fileNames := make(map[string]bool)
	for _, f := range zr.File {
		fileNames[f.Name] = true
	}

	if !fileNames["cicd-data.json"] {
		t.Error("ZIP missing cicd-data.json")
	}
	if fileNames["seed_data.json"] {
		t.Error("seed_data.json should not be present when real edges exist")
	}

	// Validate cicd-data.json is valid OpenGraph JSON
	for _, f := range zr.File {
		if f.Name == "cicd-data.json" {
			rc, err := f.Open()
			if err != nil {
				t.Fatalf("open cicd-data.json: %v", err)
			}
			data, err := io.ReadAll(rc)
			rc.Close()
			if err != nil {
				t.Fatalf("read cicd-data.json: %v", err)
			}

			var payload map[string]any
			if err := json.Unmarshal(data, &payload); err != nil {
				t.Fatalf("cicd-data.json invalid JSON: %v", err)
			}

			meta, _ := payload["metadata"].(map[string]any)
			if meta["source_kind"] != SourceKind {
				t.Errorf("source_kind = %v, want %s", meta["source_kind"], SourceKind)
			}

			graph, _ := payload["graph"].(map[string]any)
			nodes, _ := graph["nodes"].([]any)
			edges, _ := graph["edges"].([]any)
			if len(nodes) == 0 {
				t.Error("expected nodes in cicd-data.json")
			}
			if len(edges) == 0 {
				t.Error("expected edges in cicd-data.json")
			}
		}
	}
}

func TestExportEmptyBuilder(t *testing.T) {
	b := NewBuilder("https://gitlab.example.com")
	var buf bytes.Buffer
	if err := ExportToWriter(b, &buf); err != nil {
		t.Fatalf("ExportToWriter empty: %v", err)
	}

	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}

	if len(zr.File) != 2 {
		t.Errorf("expected 2 files in ZIP, got %d", len(zr.File))
	}
}
