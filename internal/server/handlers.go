package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"

	"common_auth/internal/auth"
	"common_auth/internal/config"

	ol "github.com/TreyVanderpool/oliver-golib/logging"
)

//------------------------------------------------------------------------------------
// Function: writeTextStatus
//------------------------------------------------------------------------------------
func writeTextStatus(w http.ResponseWriter, method string, status int, msg string) int {
	body := msg + "\n"
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if method != http.MethodHead {
		_, _ = io.WriteString(w, body)
	}
	return status
}

//------------------------------------------------------------------------------------
// Function: writeJSON
//------------------------------------------------------------------------------------
func writeJSON(w http.ResponseWriter, method string, status int, payload any, reqLog ol.ILogger) int {
	body, err := json.Marshal(payload)
	if err != nil {
		if reqLog != nil {
			reqLog.Error("auth: failed to marshal json response: %v", err)
		}
		return writeTextStatus(w, method, http.StatusInternalServerError, "500 internal server error")
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if method != http.MethodHead {
		_, _ = w.Write(body)
	}
	return status
}

//------------------------------------------------------------------------------------
// Function: renderLoginPage
//------------------------------------------------------------------------------------
func renderLoginPage(fsys fs.FS, w http.ResponseWriter, r *http.Request, status int, data loginPageData, reqLog ol.ILogger) {
	rawHTML, err := fs.ReadFile(fsys, "login.html")
	if err != nil {
		if reqLog != nil {
			reqLog.Error("auth: failed to read login.html: %v", err)
		}
		writeTextStatus(w, r.Method, http.StatusNotFound, "404 page not found")
		return
	}

	tmpl, err := template.New("login.html").Parse(string(rawHTML))
	if err != nil {
		if reqLog != nil {
			reqLog.Error("auth: failed to parse login.html template: %v", err)
		}
		writeTextStatus(w, r.Method, http.StatusInternalServerError, "500 internal server error")
		return
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		if reqLog != nil {
			reqLog.Error("auth: failed to execute login.html template: %v", err)
		}
		writeTextStatus(w, r.Method, http.StatusInternalServerError, "500 internal server error")
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(buf.Bytes())
	}
}

//------------------------------------------------------------------------------------
// Function: handleLoginPage
//------------------------------------------------------------------------------------
func handleLoginPage(fsys fs.FS, authSvc *auth.Service, baseLog ol.ILogger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		reqLog := config.RequestLogger(r, baseLog)
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeTextStatus(w, r.Method, http.StatusMethodNotAllowed, "405 method not allowed")
			return
		}

		rawAppUUID := ExtractAppUUIDHeader(r.Header)
		appName := ExtractAppNameHeader(r.Header)
		rawRedirect := ExtractRedirectHeader(r.Header)

		status := http.StatusOK
		var pageErr string

		appUUID, err := auth.ValidateAppUUID(rawAppUUID)
		if err != nil {
			status = http.StatusBadRequest
			pageErr = err.Error()
		} else if authSvc != nil && authSvc.HasStore() {
			appInfo, err := authSvc.ValidateApp(r.Context(), appUUID)
			if err != nil {
				errStatus, errMsg, isInternal := auth.ClassifyAuthError(err)
				if isInternal && reqLog != nil {
					reqLog.Error("auth: failed to look up app_uuid=%q: %v", appUUID, err)
				}
				status = errStatus
				pageErr = errMsg
			} else if appName == "" {
				appName = appInfo.Name
			}
		}

		if rawRedirect != "" {
			if _, err := ValidateRedirectURL(rawRedirect); err != nil {
				if status == http.StatusOK {
					status = http.StatusBadRequest
				}
				if pageErr == "" {
					pageErr = err.Error()
				}
				rawRedirect = ""
			}
		}

		data := loginPageData{
			BaseHref:    ComputeBaseHref(r),
			AppName:     appName,
			AppUUID:     appUUID,
			RedirectURL: rawRedirect,
			Error:       pageErr,
		}
		renderLoginPage(fsys, w, r, status, data, reqLog)
	}
}

//------------------------------------------------------------------------------------
// Function: parseLoginInput
//------------------------------------------------------------------------------------
func parseLoginInput(r *http.Request) (username, password, appUUID, redirectURL, appName string, err error) {
	ct := strings.ToLower(r.Header.Get("Content-Type"))

	if strings.Contains(ct, "application/json") {
		var payload LoginRequest
		dec := json.NewDecoder(io.LimitReader(r.Body, maxLoginBodyBytes))
		if err := dec.Decode(&payload); err != nil {
			return "", "", "", "", "", fmt.Errorf("invalid JSON request body: %w", err)
		}
		username = strings.TrimSpace(payload.UserID)
		if username == "" {
			username = strings.TrimSpace(payload.Username)
		}
		password = payload.Password
	} else {
		r.Body = http.MaxBytesReader(nil, r.Body, maxLoginBodyBytes)
		if err := r.ParseForm(); err != nil {
			return "", "", "", "", "", fmt.Errorf("invalid form body: %w", err)
		}
		username = QueryParamCaseInsensitive(r.PostForm, "userid", "username", "user")
		password = r.PostForm.Get("password")
	}

	appUUID = ExtractAppUUIDHeader(r.Header)
	appName = ExtractAppNameHeader(r.Header)
	redirectURL = ExtractRedirectHeader(r.Header)

	return username, password, appUUID, redirectURL, appName, nil
}

//------------------------------------------------------------------------------------
// Function: handleLoginSubmit
//------------------------------------------------------------------------------------
func handleLoginSubmit(fsys fs.FS, authSvc *auth.Service, baseLog ol.ILogger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		reqLog := config.RequestLogger(r, baseLog)
		jsonResp := WantsJSONResponse(r)

		username, password, rawAppUUID, rawRedirect, appName, err := parseLoginInput(r)
		if err != nil {
			if jsonResp {
				writeJSON(w, r.Method, http.StatusBadRequest, ErrorResponse{OK: false, Error: err.Error()}, reqLog)
				return
			}
			renderLoginPage(fsys, w, r, http.StatusBadRequest, loginPageData{
				BaseHref: ComputeBaseHref(r),
				AppName:  appName,
				Error:    err.Error(),
			}, reqLog)
			return
		}

		appUUID, err := auth.ValidateAppUUID(rawAppUUID)
		if err != nil {
			if jsonResp {
				writeJSON(w, r.Method, http.StatusBadRequest, ErrorResponse{OK: false, Error: err.Error()}, reqLog)
				return
			}
			renderLoginPage(fsys, w, r, http.StatusBadRequest, loginPageData{
				BaseHref:    ComputeBaseHref(r),
				AppName:     appName,
				RedirectURL: rawRedirect,
				Error:       err.Error(),
			}, reqLog)
			return
		}

		parsedRedirect, err := ValidateRedirectURL(rawRedirect)
		if err != nil {
			if jsonResp {
				writeJSON(w, r.Method, http.StatusBadRequest, ErrorResponse{OK: false, Error: err.Error()}, reqLog)
				return
			}
			renderLoginPage(fsys, w, r, http.StatusBadRequest, loginPageData{
				BaseHref: ComputeBaseHref(r),
				AppName:  appName,
				AppUUID:  appUUID,
				Error:    err.Error(),
			}, reqLog)
			return
		}

		authResult, err := authSvc.Authenticate(r.Context(), appUUID, username, password)
		if err != nil {
			errStatus, errMsg, isInternal := auth.ClassifyAuthError(err)
			if isInternal && reqLog != nil {
				reqLog.Error("auth: authentication failed for user=%q app_uuid=%q: %v", username, appUUID, err)
			}
			if jsonResp {
				writeJSON(w, r.Method, errStatus, ErrorResponse{OK: false, Error: errMsg}, reqLog)
				return
			}
			renderLoginPage(fsys, w, r, errStatus, loginPageData{
				BaseHref:    ComputeBaseHref(r),
				AppName:     appName,
				AppUUID:     appUUID,
				RedirectURL: rawRedirect,
				Error:       errMsg,
			}, reqLog)
			return
		}

		effectiveAppName := strings.TrimSpace(authResult.App.Name)
		if effectiveAppName == "" {
			effectiveAppName = appName
		}

		token, expiresAt, err := authSvc.GenerateTokenForAuth(authResult, effectiveAppName)
		if err != nil {
			if reqLog != nil {
				reqLog.Error("auth: failed to generate jwt for user=%q: %v", authResult.UserID, err)
			}
			if jsonResp {
				writeJSON(w, r.Method, http.StatusInternalServerError, ErrorResponse{OK: false, Error: "failed to generate session token"}, reqLog)
				return
			}
			renderLoginPage(fsys, w, r, http.StatusInternalServerError, loginPageData{
				BaseHref:    ComputeBaseHref(r),
				AppName:     effectiveAppName,
				AppUUID:     authResult.App.ID,
				RedirectURL: rawRedirect,
				Error:       "failed to generate session token",
			}, reqLog)
			return
		}

		http.SetCookie(w, &http.Cookie{
			Name:     authSvc.CookieName(),
			Value:    token,
			Path:     "/",
			MaxAge:   int(auth.TokenTTL.Seconds()),
			Expires:  expiresAt,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   IsSecureRequest(r),
		})

		finalRedirect := AppendTokenToRedirectURL(parsedRedirect, token)

		if reqLog != nil && reqLog.IsInfo() {
			reqLog.Info("signon succeeded for user=%q app=%q app_uuid=%q groups=%d expires=%s", authResult.UserID, effectiveAppName, authResult.App.ID, len(authResult.Groups), expiresAt.Format(time.RFC3339))
		}

		if !jsonResp && finalRedirect != "" {
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, finalRedirect, http.StatusFound)
			return
		}

		resp := LoginResponse{
			OK:          true,
			Token:       token,
			TokenType:   "Bearer",
			ExpiresIn:   int64(auth.TokenTTL.Seconds()),
			ExpiresAt:   expiresAt.Format(time.RFC3339),
			User:        authResult.UserID,
			Name:        authResult.UserName,
			Groups:      authResult.Groups,
			App:         effectiveAppName,
			AppUUID:     authResult.App.ID,
			RedirectURL: finalRedirect,
		}
		writeJSON(w, r.Method, http.StatusOK, resp, reqLog)
	}
}

//------------------------------------------------------------------------------------
// Function: handleLoginRoute
//------------------------------------------------------------------------------------
func handleLoginRoute(fsys fs.FS, authSvc *auth.Service, baseLog ol.ILogger) http.HandlerFunc {
	pageHandler := handleLoginPage(fsys, authSvc, baseLog)
	submitHandler := handleLoginSubmit(fsys, authSvc, baseLog)

	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			pageHandler(w, r)
		case http.MethodPost:
			submitHandler(w, r)
		default:
			w.Header().Set("Allow", "GET, HEAD, POST")
			writeTextStatus(w, r.Method, http.StatusMethodNotAllowed, "405 method not allowed")
		}
	}
}

//------------------------------------------------------------------------------------
// Function: handleAPILogin
//------------------------------------------------------------------------------------
func handleAPILogin(fsys fs.FS, authSvc *auth.Service, baseLog ol.ILogger) http.HandlerFunc {
	submitHandler := handleLoginSubmit(fsys, authSvc, baseLog)

	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeTextStatus(w, r.Method, http.StatusMethodNotAllowed, "405 method not allowed")
			return
		}
		submitHandler(w, r)
	}
}

//------------------------------------------------------------------------------------
// Function: parseAuthenticateInput
//------------------------------------------------------------------------------------
func parseAuthenticateInput(r *http.Request) (appUUID, userID, password string, err error) {
	var payload AuthenticateRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxLoginBodyBytes))
	if err := dec.Decode(&payload); err != nil {
		return "", "", "", fmt.Errorf("invalid JSON request body: %w", err)
	}

	userID = strings.TrimSpace(payload.UserID)
	if userID == "" {
		userID = strings.TrimSpace(payload.UserID2)
	}
	if userID == "" {
		userID = strings.TrimSpace(payload.Username)
	}
	password = payload.Password

	bodyUUID := strings.TrimSpace(payload.AppUUID)
	if bodyUUID == "" {
		bodyUUID = strings.TrimSpace(payload.AppID)
	}
	headerUUID := ExtractAppUUIDHeader(r.Header)

	switch {
	case bodyUUID != "" && headerUUID != "":
		normBody, err := auth.ValidateAppUUID(bodyUUID)
		if err != nil {
			return "", "", "", err
		}
		normHeader, err := auth.ValidateAppUUID(headerUUID)
		if err != nil {
			return "", "", "", err
		}
		if normBody != normHeader {
			return "", "", "", errors.New("application uuid in header and body do not match")
		}
		appUUID = normBody
	case bodyUUID != "":
		appUUID, err = auth.ValidateAppUUID(bodyUUID)
		if err != nil {
			return "", "", "", err
		}
	default:
		appUUID, err = auth.ValidateAppUUID(headerUUID)
		if err != nil {
			return "", "", "", err
		}
	}

	return appUUID, userID, password, nil
}

//------------------------------------------------------------------------------------
// Function: handleAPIAuthenticate
//------------------------------------------------------------------------------------
func handleAPIAuthenticate(authSvc *auth.Service, baseLog ol.ILogger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		reqLog := config.RequestLogger(r, baseLog)
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeTextStatus(w, r.Method, http.StatusMethodNotAllowed, "405 method not allowed")
			return
		}

		appUUID, userID, password, err := parseAuthenticateInput(r)
		if err != nil {
			writeJSON(w, r.Method, http.StatusBadRequest, ErrorResponse{OK: false, Error: err.Error()}, reqLog)
			return
		}

		authResult, err := authSvc.Authenticate(r.Context(), appUUID, userID, password)
		if err != nil {
			errStatus, errMsg, isInternal := auth.ClassifyAuthError(err)
			if isInternal && reqLog != nil {
				reqLog.Error("auth: server-side authentication failed for user=%q app_uuid=%q: %v", userID, appUUID, err)
			}
			writeJSON(w, r.Method, errStatus, ErrorResponse{OK: false, Error: errMsg}, reqLog)
			return
		}

		token, expiresAt, err := authSvc.GenerateTokenForAuth(authResult, authResult.App.Name)
		if err != nil {
			if reqLog != nil {
				reqLog.Error("auth: failed to generate jwt for user=%q app_uuid=%q: %v", authResult.UserID, authResult.App.ID, err)
			}
			writeJSON(w, r.Method, http.StatusInternalServerError, ErrorResponse{OK: false, Error: "failed to generate session token"}, reqLog)
			return
		}

		if reqLog != nil && reqLog.IsInfo() {
			reqLog.Info("server-side authentication succeeded for user=%q app=%q app_uuid=%q groups=%d expires=%s", authResult.UserID, authResult.App.Name, authResult.App.ID, len(authResult.Groups), expiresAt.Format(time.RFC3339))
		}

		resp := AuthenticateResponse{
			OK:            true,
			Authenticated: true,
			Token:         token,
			TokenType:     "Bearer",
			ExpiresIn:     int64(auth.TokenTTL.Seconds()),
			ExpiresAt:     expiresAt.Format(time.RFC3339),
			UserID:        authResult.UserID,
			User:          authResult.UserID,
			Name:          authResult.UserName,
			Groups:        authResult.Groups,
			App:           authResult.App.Name,
			AppUUID:       authResult.App.ID,
			PublicKey:     authResult.App.PublicKey,
		}
		writeJSON(w, r.Method, http.StatusOK, resp, reqLog)
	}
}

//------------------------------------------------------------------------------------
// Function: handleVerify
//------------------------------------------------------------------------------------
func handleVerify(authSvc *auth.Service, baseLog ol.ILogger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		reqLog := config.RequestLogger(r, baseLog)
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			writeTextStatus(w, r.Method, http.StatusMethodNotAllowed, "405 method not allowed")
			return
		}

		tokenString := ExtractBearerOrCookieToken(r, authSvc.CookieName())
		claims, err := authSvc.ParseTokenContext(r.Context(), tokenString)
		if err != nil {
			writeJSON(w, r.Method, http.StatusUnauthorized, VerifyResponse{
				Valid: false,
				Error: err.Error(),
			}, reqLog)
			return
		}

		var expiresAt string
		if claims.ExpiresAt != nil {
			expiresAt = claims.ExpiresAt.Time.UTC().Format(time.RFC3339)
		}

		writeJSON(w, r.Method, http.StatusOK, VerifyResponse{
			Valid:     true,
			User:      claims.Username,
			Name:      claims.Name,
			Groups:    claims.Groups,
			App:       claims.AppName,
			AppUUID:   claims.AppUUID,
			Timestamp: claims.Timestamp,
			ExpiresAt: expiresAt,
		}, reqLog)
	}
}

//------------------------------------------------------------------------------------
// Function: handleLogout
//------------------------------------------------------------------------------------
func handleLogout(authSvc *auth.Service, baseLog ol.ILogger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		reqLog := config.RequestLogger(r, baseLog)
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			writeTextStatus(w, r.Method, http.StatusMethodNotAllowed, "405 method not allowed")
			return
		}

		http.SetCookie(w, &http.Cookie{
			Name:     authSvc.CookieName(),
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			Expires:  time.Unix(0, 0).UTC(),
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   IsSecureRequest(r),
		})

		rawRedirect := ExtractRedirectHeader(r.Header)
		if rawRedirect != "" {
			parsed, err := ValidateRedirectURL(rawRedirect)
			if err != nil {
				writeJSON(w, r.Method, http.StatusBadRequest, ErrorResponse{OK: false, Error: err.Error()}, reqLog)
				return
			}
			http.Redirect(w, r, parsed.String(), http.StatusFound)
			return
		}

		writeJSON(w, r.Method, http.StatusOK, map[string]bool{"ok": true}, reqLog)
	}
}

//------------------------------------------------------------------------------------
// Function: NewServerHandler
//------------------------------------------------------------------------------------
func NewServerHandler(fsys fs.FS, authSvc *auth.Service, baseLog ol.ILogger) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/login.html", handleLoginPage(fsys, authSvc, baseLog))
	mux.HandleFunc("/{$}", handleLoginPage(fsys, authSvc, baseLog))
	mux.HandleFunc("/login", handleLoginRoute(fsys, authSvc, baseLog))
	mux.HandleFunc("/api/login", handleAPILogin(fsys, authSvc, baseLog))
	mux.HandleFunc("/api/authenticate", handleAPIAuthenticate(authSvc, baseLog))
	mux.HandleFunc("/verify", handleVerify(authSvc, baseLog))
	mux.HandleFunc("/logout", handleLogout(authSvc, baseLog))
	return mux
}
