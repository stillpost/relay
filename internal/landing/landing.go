// Package landing serves the relay's public pages: a technical overview of
// Stillpost and SPT/1 for anyone who points a browser at the relay. The
// API endpoints keep their paths; this is only what answers when a human,
// not a client, comes knocking.
package landing

import (
	_ "embed"
	"net/http"
)

//go:embed index.html
var index []byte

//go:embed og.png
var og []byte

// Install registers the landing routes on the mux. GET /{$} matches only
// the bare root, so API paths and unknown paths behave as before.
func Install(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(index)
	})
	mux.HandleFunc("GET /og.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(og)
	})
}
