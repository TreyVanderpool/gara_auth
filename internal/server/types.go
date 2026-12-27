package server

import (
	"net/http"
)

const maxLoginBodyBytes = 64 * 1024

// statusResponseWriter wraps an http.ResponseWriter to capture the written HTTP status code.
type statusResponseWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

//------------------------------------------------------------------------------------
// Function: WriteHeader
//------------------------------------------------------------------------------------
func (w *statusResponseWriter) WriteHeader(status int) {
	if !w.wroteHeader {
		w.status = status
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(status)
}

//------------------------------------------------------------------------------------
// Function: Write
//------------------------------------------------------------------------------------
func (w *statusResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.status = http.StatusOK
		w.wroteHeader = true
	}
	return w.ResponseWriter.Write(p)
}

// LoginRequest is the JSON payload accepted by the login endpoint.
type LoginRequest struct {
	UserID   string `json:"userid"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// AuthenticateRequest is the JSON payload accepted by the server-side authentication API.
type AuthenticateRequest struct {
	AppUUID  string `json:"app_uuid"`
	AppID    string `json:"app_id"`
	UserID   string `json:"userid"`
	UserID2  string `json:"user_id"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// AuthenticateResponse is the JSON payload returned by the server-side authentication API.
type AuthenticateResponse struct {
	OK            bool     `json:"ok"`
	Authenticated bool     `json:"authenticated"`
	Token         string   `json:"token"`
	TokenType     string   `json:"token_type"`
	ExpiresIn     int64    `json:"expires_in"`
	ExpiresAt     string   `json:"expires_at"`
	UserID        string   `json:"user_id"`
	User          string   `json:"user"`
	Name          string   `json:"name"`
	Groups        []string `json:"groups"`
	App           string   `json:"app"`
	AppUUID       string   `json:"app_uuid"`
	PublicKey     string   `json:"public_key,omitempty"`
}

// LoginResponse is the JSON payload returned upon successful signon.
type LoginResponse struct {
	OK          bool     `json:"ok"`
	Token       string   `json:"token"`
	TokenType   string   `json:"token_type"`
	ExpiresIn   int64    `json:"expires_in"`
	ExpiresAt   string   `json:"expires_at"`
	User        string   `json:"user"`
	Name        string   `json:"name,omitempty"`
	Groups      []string `json:"groups,omitempty"`
	App         string   `json:"app,omitempty"`
	AppUUID     string   `json:"app_uuid,omitempty"`
	RedirectURL string   `json:"redirecturl,omitempty"`
}

// ErrorResponse is the JSON payload returned for auth API errors.
type ErrorResponse struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
}

// VerifyResponse is the JSON payload returned by the token verification endpoint.
type VerifyResponse struct {
	Valid     bool     `json:"valid"`
	User      string   `json:"user,omitempty"`
	Name      string   `json:"name,omitempty"`
	Groups    []string `json:"groups,omitempty"`
	App       string   `json:"app,omitempty"`
	AppUUID   string   `json:"app_uuid,omitempty"`
	Timestamp int64    `json:"timestamp,omitempty"`
	ExpiresAt string   `json:"expires_at,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// loginPageData holds the template variables rendered into web/login.html.
type loginPageData struct {
	BaseHref    string
	AppName     string
	AppUUID     string
	RedirectURL string
	Error       string
}
