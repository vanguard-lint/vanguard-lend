// Package web serves the operator's web page. The page is static: it holds no
// data and does everything through the API.
package web

import (
	"embed"
	"net/http"
)

//go:embed assets
var assets embed.FS

// policy lets the page load only its own files and talk only to its own
// server, so text that came from an agent cannot run or leave the page.
const policy = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; " +
	"connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"

// Register adds the page to mux.
func Register(mux *http.ServeMux) {
	for route, file := range map[string]string{
		"GET /{$}":                   "index.html",
		"GET /ui/app.js":             "app.js",
		"GET /ui/style.css":          "style.css",
		"GET /ui/logo.svg":           "logo.svg",
		"GET /ui/overpass-mono.woff": "overpass-mono.woff",
	} {
		mux.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("Content-Security-Policy", policy)
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("Referrer-Policy", "no-referrer")
			h.Set("Cache-Control", "no-cache")
			http.ServeFileFS(w, r, assets, "assets/"+file)
		})
	}
}
