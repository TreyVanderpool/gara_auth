package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"common_auth/internal/config"
	"common_auth/internal/store"

	"github.com/golang-jwt/jwt/v5"
)

const TokenTTL = 12 * time.Hour

// AuthResult contains the authenticated user, groups, and application metadata.
type AuthResult struct {
	UserID   string
	UserName string
	Groups   []string
	App      store.AppInfo
}

// AuthClaims represents the JWT payload issued upon successful signon.
type AuthClaims struct {
	Username  string   `json:"username"`
	Name      string   `json:"name,omitempty"`
	Groups    []string `json:"groups,omitempty"`
	AppName   string   `json:"app,omitempty"`
	AppUUID   string   `json:"app_uuid,omitempty"`
	Timestamp int64    `json:"timestamp"`
	jwt.RegisteredClaims
}

// Service manages user signon and 12-hour JWT session token generation/verification.
type Service struct {
	jwtIssuer  string
	cookieName string
	store      store.AuthStore
	Now        func() time.Time
}

//------------------------------------------------------------------------------------
// Function: NewService
//------------------------------------------------------------------------------------
func NewService(cfg config.AuthConfig, authStore store.AuthStore) *Service {
	issuer := strings.TrimSpace(cfg.JWTIssuer)
	if issuer == "" {
		issuer = config.DefaultJWTIssuer
	}

	cookieName := strings.TrimSpace(cfg.CookieName)
	if cookieName == "" {
		cookieName = config.DefaultCookieName
	}

	return &Service{
		jwtIssuer:  issuer,
		cookieName: cookieName,
		store:      authStore,
		Now:        time.Now,
	}
}

//------------------------------------------------------------------------------------
// Function: CookieName
//------------------------------------------------------------------------------------
func (s *Service) CookieName() string {
	if s == nil || strings.TrimSpace(s.cookieName) == "" {
		return config.DefaultCookieName
	}
	return s.cookieName
}

//------------------------------------------------------------------------------------
// Function: HasStore
//------------------------------------------------------------------------------------
func (s *Service) HasStore() bool {
	return s != nil && s.store != nil
}

//------------------------------------------------------------------------------------
// Function: currentTime
//------------------------------------------------------------------------------------
func (s *Service) currentTime() time.Time {
	if s != nil && s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

//------------------------------------------------------------------------------------
// Function: isHexByte
//------------------------------------------------------------------------------------
func isHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

//------------------------------------------------------------------------------------
// Function: ValidateAppUUID
//------------------------------------------------------------------------------------
func ValidateAppUUID(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "", errors.New("application uuid contains invalid characters")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("application uuid header is required")
	}
	if len(trimmed) != 36 {
		return "", fmt.Errorf("invalid application uuid %q: must be a canonical 36-character UUID", trimmed)
	}
	for i := 0; i < len(trimmed); i++ {
		switch i {
		case 8, 13, 18, 23:
			if trimmed[i] != '-' {
				return "", fmt.Errorf("invalid application uuid %q: must be a canonical 36-character UUID", trimmed)
			}
		default:
			if !isHexByte(trimmed[i]) {
				return "", fmt.Errorf("invalid application uuid %q: must be a canonical 36-character UUID", trimmed)
			}
		}
	}
	return strings.ToLower(trimmed), nil
}

//------------------------------------------------------------------------------------
// Function: ValidateApp
//------------------------------------------------------------------------------------
func (s *Service) ValidateApp(ctx context.Context, appUUID string) (store.AppInfo, error) {
	normalizedUUID, err := ValidateAppUUID(appUUID)
	if err != nil {
		return store.AppInfo{}, err
	}
	if s.store == nil {
		return store.AppInfo{}, store.ErrStoreUnavailable
	}
	return s.store.GetAppByUUID(ctx, normalizedUUID)
}

//------------------------------------------------------------------------------------
// Function: Authenticate
//------------------------------------------------------------------------------------
func (s *Service) Authenticate(ctx context.Context, appUUID, username, password string) (AuthResult, error) {
	normalizedUUID, err := ValidateAppUUID(appUUID)
	if err != nil {
		return AuthResult{}, err
	}

	userID := strings.TrimSpace(username)
	if userID == "" {
		return AuthResult{}, errors.New("user name is required")
	}
	if password == "" {
		return AuthResult{}, errors.New("password is required")
	}
	if s.store == nil {
		return AuthResult{}, store.ErrStoreUnavailable
	}

	appInfo, err := s.store.GetAppByUUID(ctx, normalizedUUID)
	if err != nil {
		return AuthResult{}, err
	}
	if strings.TrimSpace(appInfo.SecretText) == "" {
		return AuthResult{}, store.ErrAppSecretMissing
	}

	cred, err := s.store.GetCredentialByUserID(ctx, userID)
	if err != nil {
		return AuthResult{}, err
	}

	if !store.VerifyPasswordMD5(password, cred.HashPass) {
		return AuthResult{}, store.ErrInvalidCredentials
	}

	if cred.ExpireTime != nil && !cred.ExpireTime.IsZero() && !s.currentTime().UTC().Before(cred.ExpireTime.UTC()) {
		return AuthResult{}, store.ErrAccountExpired
	}

	groups, err := s.store.GetUserGroups(ctx, cred.UserID)
	if err != nil {
		return AuthResult{}, err
	}
	if groups == nil {
		groups = make([]string, 0)
	}

	return AuthResult{
		UserID:   cred.UserID,
		UserName: cred.Name,
		Groups:   groups,
		App:      appInfo,
	}, nil
}

//------------------------------------------------------------------------------------
// Function: ClassifyAuthError
//------------------------------------------------------------------------------------
func ClassifyAuthError(err error) (int, string, bool) {
	if err == nil {
		return http.StatusOK, "", false
	}
	if errors.Is(err, store.ErrAppNotFound) ||
		errors.Is(err, store.ErrInvalidCredentials) ||
		errors.Is(err, store.ErrAccountExpired) ||
		err.Error() == "user name is required" ||
		err.Error() == "password is required" {
		return http.StatusUnauthorized, err.Error(), false
	}
	return http.StatusInternalServerError, "authentication service error", true
}

//------------------------------------------------------------------------------------
// Function: generateTokenID
//------------------------------------------------------------------------------------
func generateTokenID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generating token id: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

//------------------------------------------------------------------------------------
// Function: BuildJWTSigningKey
//------------------------------------------------------------------------------------
func BuildJWTSigningKey(appID string, timestamp int64, secretText string) ([]byte, error) {
	normalizedUUID, err := ValidateAppUUID(appID)
	if err != nil {
		return nil, err
	}
	if timestamp <= 0 {
		return nil, errors.New("token timestamp must be positive")
	}
	if strings.TrimSpace(secretText) == "" {
		return nil, store.ErrAppSecretMissing
	}
	return []byte(normalizedUUID + strconv.FormatInt(timestamp, 10) + secretText), nil
}

//------------------------------------------------------------------------------------
// Function: GenerateToken
//------------------------------------------------------------------------------------
func (s *Service) GenerateToken(username, appName, appUUID string) (string, time.Time, error) {
	normalizedUUID, err := ValidateAppUUID(appUUID)
	if err != nil {
		return "", time.Time{}, err
	}
	if s.store == nil {
		return "", time.Time{}, store.ErrStoreUnavailable
	}
	appInfo, err := s.store.GetAppByUUID(context.Background(), normalizedUUID)
	if err != nil {
		return "", time.Time{}, err
	}
	effectiveAppName := strings.TrimSpace(appName)
	if effectiveAppName == "" {
		effectiveAppName = strings.TrimSpace(appInfo.Name)
	}
	return s.generateTokenWithDetails(username, "", nil, effectiveAppName, appInfo.ID, appInfo.SecretText)
}

//------------------------------------------------------------------------------------
// Function: GenerateTokenForAuth
//------------------------------------------------------------------------------------
func (s *Service) GenerateTokenForAuth(result AuthResult, appNameOverride string) (string, time.Time, error) {
	appName := strings.TrimSpace(appNameOverride)
	if appName == "" {
		appName = strings.TrimSpace(result.App.Name)
	}
	secretText := result.App.SecretText
	appID := result.App.ID
	if strings.TrimSpace(secretText) == "" {
		if s.store == nil {
			return "", time.Time{}, store.ErrAppSecretMissing
		}
		normalizedUUID, err := ValidateAppUUID(appID)
		if err != nil {
			return "", time.Time{}, err
		}
		appInfo, err := s.store.GetAppByUUID(context.Background(), normalizedUUID)
		if err != nil {
			return "", time.Time{}, err
		}
		appID = appInfo.ID
		secretText = appInfo.SecretText
	}
	return s.generateTokenWithDetails(result.UserID, result.UserName, result.Groups, appName, appID, secretText)
}

//------------------------------------------------------------------------------------
// Function: generateTokenWithDetails
//------------------------------------------------------------------------------------
func (s *Service) generateTokenWithDetails(username, displayName string, groups []string, appName, appUUID, secretText string) (string, time.Time, error) {
	username = strings.TrimSpace(username)
	displayName = strings.TrimSpace(displayName)
	appName = strings.TrimSpace(appName)
	if username == "" {
		return "", time.Time{}, errors.New("user name is required")
	}

	normalizedUUID, err := ValidateAppUUID(appUUID)
	if err != nil {
		return "", time.Time{}, err
	}

	jti, err := generateTokenID()
	if err != nil {
		return "", time.Time{}, err
	}

	now := s.currentTime().UTC()
	timestamp := now.Unix()
	expiresAt := now.Add(TokenTTL)

	signingKey, err := BuildJWTSigningKey(normalizedUUID, timestamp, secretText)
	if err != nil {
		return "", time.Time{}, err
	}

	var claimsGroups []string
	if len(groups) > 0 {
		claimsGroups = append([]string(nil), groups...)
	}

	claims := AuthClaims{
		Username:  username,
		Name:      displayName,
		Groups:    claimsGroups,
		AppName:   appName,
		AppUUID:   normalizedUUID,
		Timestamp: timestamp,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    s.jwtIssuer,
			Subject:   username,
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			ID:        jti,
		},
	}

	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString(signingKey)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("signing jwt token: %w", err)
	}

	return signed, expiresAt, nil
}

//------------------------------------------------------------------------------------
// Function: ParseToken
//------------------------------------------------------------------------------------
func (s *Service) ParseToken(tokenString string) (*AuthClaims, error) {
	return s.ParseTokenContext(context.Background(), tokenString)
}

//------------------------------------------------------------------------------------
// Function: ParseTokenContext
//------------------------------------------------------------------------------------
func (s *Service) ParseTokenContext(ctx context.Context, tokenString string) (*AuthClaims, error) {
	tokenString = strings.TrimSpace(tokenString)
	if tokenString == "" {
		return nil, errors.New("token is required")
	}
	if s.store == nil {
		return nil, store.ErrStoreUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}

	claims := &AuthClaims{}
	parsed, err := jwt.ParseWithClaims(
		tokenString,
		claims,
		func(tok *jwt.Token) (any, error) {
			if _, ok := tok.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", tok.Header["alg"])
			}
			appUUID, err := ValidateAppUUID(claims.AppUUID)
			if err != nil {
				return nil, err
			}
			if claims.Timestamp <= 0 {
				return nil, errors.New("token timestamp is required")
			}
			appInfo, err := s.store.GetAppByUUID(ctx, appUUID)
			if err != nil {
				return nil, err
			}
			return BuildJWTSigningKey(appInfo.ID, claims.Timestamp, appInfo.SecretText)
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithTimeFunc(s.currentTime),
	)
	if err != nil {
		return nil, err
	}
	if !parsed.Valid {
		return nil, errors.New("invalid token")
	}
	return claims, nil
}
