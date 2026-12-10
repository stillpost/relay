// Package landing serves the relay's public pages: a formal overview of
// Stillpost and the published protocol specifications for anyone who points
// a browser at the relay. The API endpoints keep their paths; this is only
// what answers when a human, not a client, comes knocking.
//
// The specification pages under /spec/ are rendered by scripts/build-landing.sh
// (github.com/isworking/ssg) from the protocol repository — the single source
// of truth — and embedded here at build time. ssg writes three formats per
// page (HTML, Markdown, plain text); the handler negotiates on Accept so
// browsers get HTML, text/markdown clients get Markdown, and curl gets text.
package landing

import (
	"embed"
	"net/http"
	"path"
	"strings"
)

//go:embed index.html
var index []byte

//go:embed og.png
var og []byte

//go:embed all:spec
var specFiles embed.FS

// Install registers the landing routes on the mux. GET /{$} matches only
// the bare root, so API paths and unknown paths behave as before.
func Install(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		secureHeaders(w)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(index)
	})
	mux.HandleFunc("GET /og.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(og)
	})
	mux.HandleFunc("GET /spec", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/spec/", http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /spec/", servePage("/spec/", ""))
	// PAMP lives at the root.
	mux.HandleFunc("GET /pamp", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/pamp/", http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /pamp/", servePage("/pamp/", "pamp/"))
	// Old PAMP links pointed under /spec/.
	mux.HandleFunc("GET /spec/pamp", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/pamp/", http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /spec/pamp/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/pamp/"+strings.TrimPrefix(r.URL.Path, "/spec/pamp/"), http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /clients", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/clients/", http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /clients/", servePage("/clients/", "clients/"))
	mux.HandleFunc("GET /privacy", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/privacy/", http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /privacy/", servePage("/privacy/", "privacy/"))
}

// secureHeaders sets the framing, sniffing and transport-security headers on
// every human-facing page. The CSP carries frame-ancestors only — that
// directive is header-only (a <meta> CSP ignores it), and the pages' own
// inline styles mean a fuller CSP here would be misleading.
func secureHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
	w.Header().Set("Strict-Transport-Security", "max-age=31536000")
}

// negotiateFormat picks the rendering a client asked for. ssg publishes the
// same page as index.html, index.md and index.txt; the Accept header decides.
func negotiateFormat(accept string) (ext, contentType string) {
	switch {
	case strings.Contains(accept, "text/markdown"):
		return ".md", "text/markdown; charset=utf-8"
	case strings.Contains(accept, "text/html"):
		return ".html", "text/html; charset=utf-8"
	default:
		// curl, feed fetchers and anything non-specific get plain text.
		return ".txt", "text/plain; charset=utf-8"
	}
}

// servePage serves one site section from the embedded output: a URL prefix
// ("/spec/") backed by a subdirectory of the ssg dist ("" for the root,
// "clients/" for /clients/). Honours Accept-based content negotiation and
// direct extension requests.
func servePage(urlPrefix, dir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		secureHeaders(w)
		siteFile(w, r, urlPrefix, dir)
	}
}

// siteFile resolves one page of the embedded site.
func siteFile(w http.ResponseWriter, r *http.Request, urlPrefix, dir string) {
	p := strings.TrimPrefix(r.URL.Path, urlPrefix)
	// A trailing slash or directory-style URL means the page's index.
	isDir := p == "" || strings.HasSuffix(p, "/")
	p = strings.Trim(p, "/")
	if isDir || p == "" {
		p = path.Join(p, "index")
	}
	// An extension-less URL is negotiated (HTML / Markdown / plain text);
	// an explicit extension is served directly from the known set.
	ext := path.Ext(p)
	if ext == "" {
		ext, _ = negotiateFormat(r.Header.Get("Accept"))
		p += ext
	}
	var contentType, format string
	switch ext {
	case ".html":
		contentType, format = "text/html; charset=utf-8", "html"
	case ".md":
		contentType, format = "text/markdown; charset=utf-8", "md"
	case ".txt":
		contentType, format = "text/plain; charset=utf-8", "txt"
	case ".css":
		contentType, format = "text/css; charset=utf-8", ""
	case ".xml":
		contentType, format = "application/xml; charset=utf-8", ""
	default:
		http.NotFound(w, r)
		return
	}
	b, err := specFiles.ReadFile("spec/" + dir + p)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", contentType)
	// /clients/ and /spec/*/ change with the Accept header (html vs markdown
	// vs plain text); without Vary a shared cache could serve one rendering
	// to every client.
	if format != "" {
		w.Header().Set("Vary", "Accept")
	}
	w.Header().Set("Cache-Control", "public, max-age=3600")
	if format != "" {
		// The same page exists in three renderings; say which one is served
		// (X-SSG-Format, ssg's convention) and where the others live
		// (Link rel=alternate), so text-capable clients can find them.
		w.Header().Set("X-SSG-Format", format)
		if ext == ".html" {
			base := strings.TrimSuffix(urlPrefix, "/") + "/" + strings.TrimSuffix(p, ext)
			w.Header().Set("Link", "<"+base+".md>; rel=\"alternate\", <"+base+".txt>; rel=\"alternate\"")
		}
	}
	_, _ = w.Write(b)
}
