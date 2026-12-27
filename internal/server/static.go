package server

import (
	"context"
	"io"
	"io/fs"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"common_auth/internal/config"

	gara "github.com/TreyVanderpool/gara_go_lib"
	ol "github.com/TreyVanderpool/oliver-golib/logging"
)

var AllowedContentTypes = map[string]string{
	".html": "text/html; charset=utf-8",
	".css":  "text/css; charset=utf-8",
	".js":   "application/javascript; charset=utf-8",
	".png":  "image/png",
	".jpeg": "image/jpeg",
	".jpg":  "image/jpeg",
}

// cachedAsset holds an in-memory copy of a static web asset and its response metadata.
type cachedAsset struct {
	data        []byte
	contentType string
	modTime     time.Time
}

// AssetCache provides concurrency-safe in-memory caching for static web assets.
type AssetCache struct {
	mu      sync.RWMutex
	entries map[string]cachedAsset
}

//------------------------------------------------------------------------------------
// Function: NewAssetCache
//------------------------------------------------------------------------------------
func NewAssetCache() *AssetCache {
	return &AssetCache{
		entries: make(map[string]cachedAsset),
	}
}

//------------------------------------------------------------------------------------
// Function: get
//------------------------------------------------------------------------------------
func (c *AssetCache) get(key string) (cachedAsset, bool) {
	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()
	return entry, ok
}

//------------------------------------------------------------------------------------
// Function: set
//------------------------------------------------------------------------------------
func (c *AssetCache) set(key string, entry cachedAsset) {
	c.mu.Lock()
	c.entries[key] = entry
	c.mu.Unlock()
}

//------------------------------------------------------------------------------------
// Function: CleanRequestPath
//------------------------------------------------------------------------------------
func CleanRequestPath(reqPath string) (string, int) {
	if strings.ContainsRune(reqPath, 0) || strings.Contains(reqPath, `\`) {
		return "", http.StatusBadRequest
	}

	if slices.Contains(strings.Split(reqPath, "/"), "..") {
		return "", http.StatusBadRequest
	}

	cleaned := path.Clean("/" + reqPath)
	rel := strings.TrimPrefix(cleaned, "/")

	if rel == "" {
		rel = "login.html"
	}

	if !fs.ValidPath(rel) {
		return "", http.StatusBadRequest
	}

	return rel, http.StatusOK
}

//------------------------------------------------------------------------------------
// Function: ResolveAssetPath
//------------------------------------------------------------------------------------
func ResolveAssetPath(fsys fs.FS, reqPath string) (string, string, int) {
	rel, status := CleanRequestPath(reqPath)
	if status != http.StatusOK {
		return "", "", status
	}

	if info, err := fs.Stat(fsys, rel); err == nil && info.IsDir() {
		rel = path.Join(rel, "login.html")
	}

	ext := strings.ToLower(path.Ext(rel))
	contentType, ok := AllowedContentTypes[ext]
	if !ok {
		return "", "", http.StatusNotFound
	}

	return rel, contentType, http.StatusOK
}

//------------------------------------------------------------------------------------
// Function: writeCachedAsset
//------------------------------------------------------------------------------------
func writeCachedAsset(w http.ResponseWriter, method, rel string, entry cachedAsset, reqLog ol.ILogger) int {
	w.Header().Set("Content-Type", entry.contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(entry.data)))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-cache")

	if !entry.modTime.IsZero() {
		w.Header().Set("Last-Modified", entry.modTime.UTC().Format(http.TimeFormat))
	}

	w.WriteHeader(http.StatusOK)

	if method == http.MethodHead {
		return http.StatusOK
	}

	if _, err := w.Write(entry.data); err != nil && reqLog != nil {
		reqLog.Error("auth: error writing cached %q: %v", rel, err)
	}

	return http.StatusOK
}

//------------------------------------------------------------------------------------
// Function: ServeStatic
//------------------------------------------------------------------------------------
func ServeStatic(fsys fs.FS, method, reqPath string, w http.ResponseWriter, reqLog ol.ILogger) int {
	return ServeStaticWithCache(fsys, method, reqPath, w, reqLog, nil)
}

//------------------------------------------------------------------------------------
// Function: ServeStaticWithCache
//------------------------------------------------------------------------------------
func ServeStaticWithCache(fsys fs.FS, method, reqPath string, w http.ResponseWriter, reqLog ol.ILogger, cache *AssetCache) int {
	if method != http.MethodGet && method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		return writeTextStatus(w, method, http.StatusMethodNotAllowed, "405 method not allowed")
	}

	cleanRel, status := CleanRequestPath(reqPath)
	if status != http.StatusOK {
		return writeTextStatus(w, method, http.StatusBadRequest, "400 bad request")
	}

	if cache != nil {
		if entry, ok := cache.get(cleanRel); ok {
			if reqLog != nil && reqLog.IsTrace() {
				reqLog.Trace("serving static asset %q from cache (%d bytes)", cleanRel, len(entry.data))
			}
			return writeCachedAsset(w, method, cleanRel, entry, reqLog)
		}
	}

	rel, contentType, status := ResolveAssetPath(fsys, reqPath)
	if status != http.StatusOK {
		if status == http.StatusBadRequest {
			return writeTextStatus(w, method, http.StatusBadRequest, "400 bad request")
		}
		return writeTextStatus(w, method, http.StatusNotFound, "404 page not found")
	}

	if cache != nil && rel != cleanRel {
		if entry, ok := cache.get(rel); ok {
			if reqLog != nil && reqLog.IsTrace() {
				reqLog.Trace("serving static asset %q from cache (%d bytes)", rel, len(entry.data))
			}
			return writeCachedAsset(w, method, rel, entry, reqLog)
		}
	}

	f, err := fsys.Open(rel)
	if err != nil {
		return writeTextStatus(w, method, http.StatusNotFound, "404 page not found")
	}
	defer f.Close()

	stat, err := f.Stat()
	if err != nil || stat.IsDir() {
		return writeTextStatus(w, method, http.StatusNotFound, "404 page not found")
	}

	if cache != nil {
		data, err := io.ReadAll(f)
		if err != nil {
			if reqLog != nil {
				reqLog.Error("auth: error reading %q: %v", rel, err)
			}
			return writeTextStatus(w, method, http.StatusInternalServerError, "500 internal server error")
		}

		entry := cachedAsset{
			data:        data,
			contentType: contentType,
			modTime:     stat.ModTime(),
		}
		cache.set(rel, entry)

		if reqLog != nil && reqLog.IsDebug() {
			reqLog.Debug("cached static asset %q (%d bytes)", rel, len(data))
		}
		return writeCachedAsset(w, method, rel, entry, reqLog)
	}

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.FormatInt(stat.Size(), 10))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-cache")

	if !stat.ModTime().IsZero() {
		w.Header().Set("Last-Modified", stat.ModTime().UTC().Format(http.TimeFormat))
	}

	w.WriteHeader(http.StatusOK)

	if method == http.MethodHead {
		return http.StatusOK
	}

	if _, err := io.Copy(w, f); err != nil && reqLog != nil {
		reqLog.Error("auth: error streaming %q: %v", rel, err)
	}

	return http.StatusOK
}

//------------------------------------------------------------------------------------
// Function: NewStaticHandler
//------------------------------------------------------------------------------------
func NewStaticHandler(fsys fs.FS, baseLog ol.ILogger) gara.Handler {
	cache := NewAssetCache()

	return func(_ context.Context, req *gara.IncomingRequest, w *gara.ResponseWriter) {
		start := time.Now()
		reqLog := config.NewRequestLogger(baseLog, req.Query)
		status := ServeStaticWithCache(fsys, req.Method, req.Path, w, reqLog, cache)
		if reqLog != nil && reqLog.IsInfo() {
			reqLog.Info("%s %s -> %d (%s)", req.Method, req.Path, status, time.Since(start).Round(time.Microsecond))
		}
	}
}
