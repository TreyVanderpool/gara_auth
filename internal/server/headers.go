package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const (
	HeaderAppUUID     = "X-App-UUID"
	HeaderAppName     = "X-App-Name"
	HeaderRedirectURL = "X-Redirect-URL"
)

// appNameContextKey is the context key used to attach the Gara application prefix from IncomingRequest.
type appNameContextKey struct{}

//------------------------------------------------------------------------------------
// Function: WithAppName
//------------------------------------------------------------------------------------
func WithAppName(ctx context.Context, appName string) context.Context {
	return context.WithValue(ctx, appNameContextKey{}, strings.TrimSpace(appName))
}

//------------------------------------------------------------------------------------
// Function: AppNameFromContext
//------------------------------------------------------------------------------------
func AppNameFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if appName, ok := ctx.Value(appNameContextKey{}).(string); ok {
		return appName
	}
	return ""
}

//------------------------------------------------------------------------------------
// Function: QueryParamCaseInsensitive
//------------------------------------------------------------------------------------
func QueryParamCaseInsensitive(values url.Values, names ...string) string {
	if len(values) == 0 {
		return ""
	}
	for _, target := range names {
		if v := strings.TrimSpace(values.Get(target)); v != "" {
			return v
		}
		for key, vals := range values {
			if strings.EqualFold(key, target) {
				for _, v := range vals {
					if trimmed := strings.TrimSpace(v); trimmed != "" {
						return trimmed
					}
				}
			}
		}
	}
	return ""
}

//------------------------------------------------------------------------------------
// Function: HeaderValueCaseInsensitive
//------------------------------------------------------------------------------------
func HeaderValueCaseInsensitive(h http.Header, names ...string) string {
	if len(h) == 0 {
		return ""
	}
	for _, target := range names {
		if v := strings.TrimSpace(h.Get(target)); v != "" {
			return v
		}
		for key, vals := range h {
			if strings.EqualFold(key, target) {
				for _, v := range vals {
					if trimmed := strings.TrimSpace(v); trimmed != "" {
						return trimmed
					}
				}
			}
		}
	}
	return ""
}

//------------------------------------------------------------------------------------
// Function: ExtractAppUUIDHeader
//------------------------------------------------------------------------------------
func ExtractAppUUIDHeader(h http.Header) string {
	return HeaderValueCaseInsensitive(h,
		HeaderAppUUID,
		"X-App-ID",
		"X-Application-UUID",
		"X-Application-ID",
		"X-UUID",
		"App-UUID",
		"App-ID",
		"app_uuid",
		"app_id",
		"uuid",
	)
}

//------------------------------------------------------------------------------------
// Function: ExtractAppNameHeader
//------------------------------------------------------------------------------------
func ExtractAppNameHeader(h http.Header) string {
	return HeaderValueCaseInsensitive(h,
		HeaderAppName,
		"X-App",
		"X-Application-Name",
		"X-Application",
		"App-Name",
		"App",
		"appname",
		"app_name",
		"application",
		"application_name",
	)
}

//------------------------------------------------------------------------------------
// Function: ExtractRedirectHeader
//------------------------------------------------------------------------------------
func ExtractRedirectHeader(h http.Header) string {
	return HeaderValueCaseInsensitive(h,
		HeaderRedirectURL,
		"X-Redirect",
		"X-Return-URL",
		"Redirect-URL",
		"redirecturl",
		"redirect_url",
		"redirect",
		"returnurl",
		"return_url",
	)
}

//------------------------------------------------------------------------------------
// Function: ValidateRedirectURL
//------------------------------------------------------------------------------------
func ValidateRedirectURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if strings.ContainsAny(raw, "\r\n\x00") {
		return nil, errors.New("redirecturl contains invalid characters")
	}
	if strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, `/\`) {
		return nil, errors.New("protocol-relative redirecturl is not allowed")
	}

	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid redirecturl: %w", err)
	}

	if parsed.Scheme != "" {
		scheme := strings.ToLower(parsed.Scheme)
		if scheme != "http" && scheme != "https" {
			return nil, fmt.Errorf("unsupported redirecturl scheme %q", parsed.Scheme)
		}
		if parsed.Host == "" {
			return nil, errors.New("redirecturl is missing host")
		}
	} else {
		if !strings.HasPrefix(raw, "/") {
			return nil, errors.New("relative redirecturl must start with '/'")
		}
	}

	return parsed, nil
}

//------------------------------------------------------------------------------------
// Function: AppendTokenToRedirectURL
//------------------------------------------------------------------------------------
func AppendTokenToRedirectURL(parsed *url.URL, token string) string {
	if parsed == nil {
		return ""
	}
	u := *parsed
	q := u.Query()
	q.Set("token", token)
	u.RawQuery = q.Encode()
	return u.String()
}

//------------------------------------------------------------------------------------
// Function: IsSecureRequest
//------------------------------------------------------------------------------------
func IsSecureRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

//------------------------------------------------------------------------------------
// Function: WantsJSONResponse
//------------------------------------------------------------------------------------
func WantsJSONResponse(r *http.Request) bool {
	if r.URL != nil && r.URL.Path == "/api/login" {
		return true
	}
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") {
		return true
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(accept, "application/json")
}

//------------------------------------------------------------------------------------
// Function: ComputeBaseHref
//------------------------------------------------------------------------------------
func ComputeBaseHref(r *http.Request) string {
	appPrefix := strings.Trim(AppNameFromContext(r.Context()), "/")
	if appPrefix == "" {
		return "/"
	}
	return "/" + url.PathEscape(appPrefix) + "/"
}

//------------------------------------------------------------------------------------
// Function: ExtractBearerOrCookieToken
//------------------------------------------------------------------------------------
func ExtractBearerOrCookieToken(r *http.Request, cookieName string) string {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authHeader) > 7 && strings.EqualFold(authHeader[:7], "Bearer ") {
		if tok := strings.TrimSpace(authHeader[7:]); tok != "" {
			return tok
		}
	}
	if tok := strings.TrimSpace(r.URL.Query().Get("token")); tok != "" {
		return tok
	}
	if cookie, err := r.Cookie(cookieName); err == nil {
		if tok := strings.TrimSpace(cookie.Value); tok != "" {
			return tok
		}
	}
	return ""
}
