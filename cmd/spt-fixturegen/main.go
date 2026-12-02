// Command spt-fixturegen writes the Go-generated SPT/1 cross-implementation
// fixture file. It self-verifies before writing.
package main

import (
	"encoding/json"
	"flag"
	"log"
	"os"

	"github.com/stillpost/relay/internal/conformance"
)

func main() {
	out := flag.String("out", "../testvectors/go_vectors.json", "output path")
	flag.Parse()
	f, err := conformance.Generate()
	if err != nil {
		log.Fatal(err)
	}
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		log.Fatal(err)
	}
	if err := conformance.Verify(raw); err != nil {
		log.Fatalf("self-verification failed: %v", err)
	}
	if err := os.WriteFile(*out, append(raw, '\n'), 0o644); err != nil {
		log.Fatal(err)
	}
	log.Printf("wrote %s (%d bytes)", *out, len(raw))
}
