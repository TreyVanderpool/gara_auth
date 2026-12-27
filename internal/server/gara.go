package server

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"common_auth/internal/auth"
	"common_auth/internal/config"

	gara "github.com/TreyVanderpool/gara_go_lib"
	ol "github.com/TreyVanderpool/oliver-golib/logging"
)

//------------------------------------------------------------------------------------
// Function: BuildHTTPRequest
//------------------------------------------------------------------------------------
func BuildHTTPRequest(ctx context.Context, req *gara.IncomingRequest) (*http.Request, error) {
	if strings.ContainsRune(req.Path, 0) || strings.Contains(req.Path, `\`) {
		return nil, fmt.Errorf("invalid request path %q", req.Path)
	}
	if slices.Contains(strings.Split(req.Path, "/"), "..") {
		return nil, fmt.Errorf("path traversal rejected in %q", req.Path)
	}

	reqPath := req.Path
	if !strings.HasPrefix(reqPath, "/") {
		reqPath = "/" + reqPath
	}

	u := &url.URL{
		Path:     reqPath,
		RawQuery: strings.TrimPrefix(req.Query, "?"),
	}

	httpReq, err := http.NewRequestWithContext(ctx, req.Method, u.String(), bytes.NewReader(req.Body))
	if err != nil {
		return nil, err
	}
	if req.Headers != nil {
		httpReq.Header = req.Headers.Clone()
	}
	return httpReq, nil
}

//------------------------------------------------------------------------------------
// Function: NewAppHandler
//------------------------------------------------------------------------------------
func NewAppHandler(fsys fs.FS, authSvc *auth.Service, baseLog ol.ILogger) gara.Handler {
	if authSvc == nil {
		authSvc = auth.NewService(config.AuthConfig{}, nil)
	}
	serverMux := NewServerHandler(fsys, authSvc, baseLog)
	cache := NewAssetCache()

	return func(ctx context.Context, req *gara.IncomingRequest, w *gara.ResponseWriter) {
		start := time.Now()
		reqLog := config.NewRequestLogger(baseLog, req.Query)
		ctx = config.WithRequestLogger(ctx, reqLog)
		reqAppName := strings.TrimSpace(req.AppName)
		if reqAppName == "" {
			reqAppName = config.DefaultAppName
		}
		ctx = WithAppName(ctx, reqAppName)

		if httpReq, err := BuildHTTPRequest(ctx, req); err == nil {
			if _, pattern := serverMux.Handler(httpReq); pattern != "" {
				rec := &statusResponseWriter{
					ResponseWriter: w,
					status:         http.StatusOK,
				}
				serverMux.ServeHTTP(rec, httpReq)
				if reqLog != nil && reqLog.IsDebug() {
					reqLog.Debug("(%.6f): %s %s -> %d", float64(time.Since(start).Round(time.Microsecond).Microseconds())/1000000.0, req.Method, req.Path, rec.status)
				}
				return
			}
		}

		status := ServeStaticWithCache(fsys, req.Method, req.Path, w, reqLog, cache)
		if reqLog != nil && reqLog.IsDebug() {
			reqLog.Debug("(%.6f): %s %s -> %d", float64(time.Since(start).Round(time.Microsecond).Microseconds())/1000000.0, req.Method, req.Path, status)
		}
	}
}
