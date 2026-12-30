package pqvectors

import (
	"bytes"
	"flag"
	"os"
	"testing"
)

var update = flag.Bool("update", false, "refresh experimental fixtures using Go 1.26")

func TestFixtures(t *testing.T) {
	for _, name := range []string{"payload-encryption-pq", "suite-advertisement", "suite-selection"} {
		t.Run(name, func(t *testing.T) {
			path := "../../../conformance/experimental/" + name + ".json"
			got := generate(t, name)
			if *update {
				if err := os.WriteFile(path, got, 0644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatal("fixture differs from deterministic Go output")
			}
		})
	}
}
