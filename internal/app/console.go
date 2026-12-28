package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	consoleHashLength     = 16
	consolePageCache      = "no-cache"
	consoleAssetCache     = "public, max-age=31536000, immutable"
	consoleIndex          = "index.html"
	consolePlaceholder    = "placeholder.html"
	consolePlaceholderCSS = "placeholder.css"
)

type consoleAsset struct {
	content []byte
	etag    string
	hash    string
}

type consoleServer struct {
	files  map[string]consoleAsset
	page   consoleAsset
	hashed map[string]string
}

var (
	consoleOnce    sync.Once
	consoleHandler http.Handler
)

// embeddedConsole serves the embedded dashboard files with content hashes and
// cache headers. A source build without the generated dashboard serves the
// committed placeholder page that explains how to build it. Build failures are
// reported once and answer 500 rather than falling back to an unversioned asset
// server.
func embeddedConsole() http.Handler {
	consoleOnce.Do(func() {
		sub, err := fs.Sub(assets, "assets")
		if err != nil {
			slog.Error("console assets unavailable", "error", err)
			consoleHandler = consoleUnavailable()
			return
		}
		handler, err := newConsoleHandler(sub)
		if err != nil {
			slog.Error("console assets unavailable", "error", err)
			consoleHandler = consoleUnavailable()
			return
		}
		consoleHandler = handler
	})
	return consoleHandler
}

func consoleUnavailable() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "console unavailable", http.StatusInternalServerError)
	})
}

func newConsoleHandler(fsys fs.FS) (*consoleServer, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("read console assets: %w", err)
	}
	files := make(map[string]consoleAsset, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		content, err := fs.ReadFile(fsys, entry.Name())
		if err != nil {
			return nil, fmt.Errorf("read console asset %s: %w", entry.Name(), err)
		}
		files[entry.Name()] = newConsoleAsset(content)
	}
	index, ok := files[consoleIndex]
	if !ok {
		if placeholder, ok := unbuiltConsole(files); ok {
			return placeholder, nil
		}
		return nil, fmt.Errorf("console index.html is missing")
	}
	delete(files, consolePlaceholder)
	delete(files, consolePlaceholderCSS)
	page := index.content
	hashed := make(map[string]string, 2)
	for _, name := range []string{"app.js", "style.css"} {
		asset, ok := files[name]
		if !ok {
			return nil, fmt.Errorf("console asset %s is missing", name)
		}
		marker := []byte(`="/` + name + `"`)
		if !bytes.Contains(page, marker) {
			return nil, fmt.Errorf("console index.html does not reference /%s", name)
		}
		page = bytes.ReplaceAll(page, marker, []byte(`="`+consoleAssetPath(name, asset.hash)+`"`))
		hashed[name] = asset.hash
	}
	return &consoleServer{files: files, page: newConsoleAsset(page), hashed: hashed}, nil
}

func newConsoleAsset(content []byte) consoleAsset {
	sum := sha256.Sum256(content)
	digest := hex.EncodeToString(sum[:])
	return consoleAsset{content: content, etag: `"` + digest + `"`, hash: digest[:consoleHashLength]}
}

// unbuiltConsole builds the handler for a source tree that was never built:
// the committed placeholder page answers the console page and no other file
// is served.
func unbuiltConsole(files map[string]consoleAsset) (*consoleServer, bool) {
	placeholder, ok := files[consolePlaceholder]
	if !ok {
		return nil, false
	}
	delete(files, consolePlaceholder)
	return &consoleServer{files: files, page: newConsoleAsset(placeholder.content), hashed: map[string]string{}}, true
}

func consoleAssetPath(name, hash string) string {
	return "/static/" + hash + "/" + name
}

func (c *consoleServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case path == "/" || path == "/index.html":
		c.serve(w, r, "index.html", c.page, consolePageCache)
	case strings.HasPrefix(path, "/static/"):
		c.serveHashed(w, r, path)
	case strings.HasPrefix(path, "/"):
		c.servePlain(w, r, strings.TrimPrefix(path, "/"))
	default:
		http.NotFound(w, r)
	}
}

func (c *consoleServer) serveHashed(w http.ResponseWriter, r *http.Request, path string) {
	parts := strings.Split(strings.TrimPrefix(path, "/static/"), "/")
	if len(parts) != 2 || len(parts[0]) != consoleHashLength || parts[1] == "" {
		http.NotFound(w, r)
		return
	}
	hash, ok := c.hashed[parts[1]]
	if !ok || hash != parts[0] {
		http.NotFound(w, r)
		return
	}
	c.serve(w, r, parts[1], c.files[parts[1]], consoleAssetCache)
}

func (c *consoleServer) servePlain(w http.ResponseWriter, r *http.Request, name string) {
	if name == "" || strings.Contains(name, "/") || name == "index.html" {
		http.NotFound(w, r)
		return
	}
	asset, ok := c.files[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	c.serve(w, r, name, asset, consolePageCache)
}

func (c *consoleServer) serve(w http.ResponseWriter, r *http.Request, name string, asset consoleAsset, cacheControl string) {
	w.Header().Set("Cache-Control", cacheControl)
	w.Header().Set("ETag", asset.etag)
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(asset.content))
}
