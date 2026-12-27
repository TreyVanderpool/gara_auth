package store

import (
	"context"
	"crypto/md5"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"common_auth/internal/config"

	mysql "github.com/go-sql-driver/mysql"
)

const (
	DefaultMySQLPort            = 3306
	DefaultMySQLMaxOpenConns    = 10
	DefaultMySQLMaxIdleConns    = 5
	DefaultMySQLConnMaxLifetime = 5 * time.Minute
	DefaultMySQLConnTimeout     = 5 * time.Second
)

var (
	ErrAppNotFound        = errors.New("application uuid is not registered")
	ErrAppSecretMissing   = errors.New("application secret_text is not configured")
	ErrInvalidCredentials = errors.New("invalid user name or password")
	ErrAccountExpired     = errors.New("user credentials have expired")
	ErrStoreUnavailable   = errors.New("authentication store is not configured")
)

// AppInfo represents a registered application row from the app_info table.
type AppInfo struct {
	ID         string
	Name       string
	PublicKey  string
	SecretText string
}

// UserCredential represents a user account row from the credentials table.
type UserCredential struct {
	UserID     string
	Name       string
	HashPass   string
	ExpireTime *time.Time
}

// AuthStore abstracts database operations required to authenticate users and applications.
type AuthStore interface {
	GetAppByUUID(ctx context.Context, appUUID string) (AppInfo, error)
	GetCredentialByUserID(ctx context.Context, userID string) (UserCredential, error)
	GetUserGroups(ctx context.Context, userID string) ([]string, error)
	Close() error
}

// MySQLAuthStore implements AuthStore backed by a MySQL database.
type MySQLAuthStore struct {
	db *sql.DB
}

//------------------------------------------------------------------------------------
// Function: parseOptionalDuration
//------------------------------------------------------------------------------------
func parseOptionalDuration(raw string, fallback time.Duration, fieldName string) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, fmt.Errorf("invalid database.%s %q: %w", fieldName, raw, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("database.%s must be positive, got %q", fieldName, raw)
	}
	return d, nil
}

//------------------------------------------------------------------------------------
// Function: ValidateDatabaseConfig
//------------------------------------------------------------------------------------
func ValidateDatabaseConfig(cfg config.DatabaseConfig) error {
	if strings.TrimSpace(cfg.Host) == "" {
		return errors.New("database.host is required")
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return fmt.Errorf("invalid database.port %d: must be between 1 and 65535", cfg.Port)
	}
	if strings.TrimSpace(cfg.User) == "" {
		return errors.New("database.user is required")
	}
	if strings.TrimSpace(cfg.Database) == "" {
		return errors.New("database.database is required")
	}
	if _, err := parseOptionalDuration(cfg.ConnMaxLifetime, DefaultMySQLConnMaxLifetime, "conn_max_lifetime"); err != nil {
		return err
	}
	if _, err := parseOptionalDuration(cfg.ConnTimeout, DefaultMySQLConnTimeout, "conn_timeout"); err != nil {
		return err
	}
	return nil
}

//------------------------------------------------------------------------------------
// Function: BuildMySQLDSN
//------------------------------------------------------------------------------------
func BuildMySQLDSN(cfg config.DatabaseConfig) (string, error) {
	if err := ValidateDatabaseConfig(cfg); err != nil {
		return "", err
	}

	port := cfg.Port
	if port == 0 {
		port = DefaultMySQLPort
	}

	connTimeout, err := parseOptionalDuration(cfg.ConnTimeout, DefaultMySQLConnTimeout, "conn_timeout")
	if err != nil {
		return "", err
	}

	mc := mysql.NewConfig()
	mc.Net = "tcp"
	mc.Addr = net.JoinHostPort(strings.TrimSpace(cfg.Host), strconv.Itoa(port))
	mc.User = strings.TrimSpace(cfg.User)
	mc.Passwd = cfg.Password
	mc.DBName = strings.TrimSpace(cfg.Database)
	mc.ParseTime = true
	mc.Loc = time.UTC
	mc.Timeout = connTimeout

	if len(cfg.Params) > 0 {
		mc.Params = make(map[string]string, len(cfg.Params))
		for k, v := range cfg.Params {
			key := strings.TrimSpace(k)
			if key != "" {
				mc.Params[key] = v
			}
		}
	}

	return mc.FormatDSN(), nil
}

//------------------------------------------------------------------------------------
// Function: NewMySQLAuthStore
//------------------------------------------------------------------------------------
func NewMySQLAuthStore(db *sql.DB) *MySQLAuthStore {
	return &MySQLAuthStore{db: db}
}

//------------------------------------------------------------------------------------
// Function: OpenMySQLAuthStore
//------------------------------------------------------------------------------------
func OpenMySQLAuthStore(ctx context.Context, cfg config.DatabaseConfig) (*MySQLAuthStore, error) {
	dsn, err := BuildMySQLDSN(cfg)
	if err != nil {
		return nil, err
	}

	maxLifetime, err := parseOptionalDuration(cfg.ConnMaxLifetime, DefaultMySQLConnMaxLifetime, "conn_max_lifetime")
	if err != nil {
		return nil, err
	}

	connTimeout, err := parseOptionalDuration(cfg.ConnTimeout, DefaultMySQLConnTimeout, "conn_timeout")
	if err != nil {
		return nil, err
	}

	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, fmt.Errorf("opening mysql database: %w", err)
	}

	maxOpen := cfg.MaxOpenConns
	if maxOpen <= 0 {
		maxOpen = DefaultMySQLMaxOpenConns
	}
	maxIdle := cfg.MaxIdleConns
	if maxIdle <= 0 {
		maxIdle = DefaultMySQLMaxIdleConns
	}
	if maxIdle > maxOpen {
		maxIdle = maxOpen
	}

	db.SetMaxOpenConns(maxOpen)
	db.SetMaxIdleConns(maxIdle)
	db.SetConnMaxLifetime(maxLifetime)

	pingCtx, cancel := context.WithTimeout(ctx, connTimeout)
	defer cancel()

	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("connecting to mysql database: %w", err)
	}

	return NewMySQLAuthStore(db), nil
}

//------------------------------------------------------------------------------------
// Function: Close
//------------------------------------------------------------------------------------
func (s *MySQLAuthStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

//------------------------------------------------------------------------------------
// Function: GetAppByUUID
//------------------------------------------------------------------------------------
func (s *MySQLAuthStore) GetAppByUUID(ctx context.Context, appUUID string) (AppInfo, error) {
	if s == nil || s.db == nil {
		return AppInfo{}, ErrStoreUnavailable
	}

	const query = "SELECT id, name, public_key, secret_text FROM app_info WHERE id = ?"
	var app AppInfo
	var publicKey sql.NullString
	var secretText sql.NullString
	err := s.db.QueryRowContext(ctx, query, appUUID).Scan(&app.ID, &app.Name, &publicKey, &secretText)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return AppInfo{}, ErrAppNotFound
		}
		return AppInfo{}, fmt.Errorf("querying app_info: %w", err)
	}

	app.ID = strings.ToLower(strings.TrimSpace(app.ID))
	app.Name = strings.TrimSpace(app.Name)
	if publicKey.Valid {
		app.PublicKey = publicKey.String
	}
	if secretText.Valid {
		app.SecretText = secretText.String
	}
	return app, nil
}

//------------------------------------------------------------------------------------
// Function: GetCredentialByUserID
//------------------------------------------------------------------------------------
func (s *MySQLAuthStore) GetCredentialByUserID(ctx context.Context, userID string) (UserCredential, error) {
	if s == nil || s.db == nil {
		return UserCredential{}, ErrStoreUnavailable
	}

	const query = "SELECT user_id, name, hash_pass, expire_time FROM credentials WHERE user_id = ?"
	var cred UserCredential
	var expireTime sql.NullTime
	err := s.db.QueryRowContext(ctx, query, userID).Scan(&cred.UserID, &cred.Name, &cred.HashPass, &expireTime)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return UserCredential{}, ErrInvalidCredentials
		}
		return UserCredential{}, fmt.Errorf("querying credentials: %w", err)
	}

	cred.UserID = strings.TrimSpace(cred.UserID)
	cred.Name = strings.TrimSpace(cred.Name)
	if expireTime.Valid {
		t := expireTime.Time.UTC()
		cred.ExpireTime = &t
	}
	return cred, nil
}

//------------------------------------------------------------------------------------
// Function: GetUserGroups
//------------------------------------------------------------------------------------
func (s *MySQLAuthStore) GetUserGroups(ctx context.Context, userID string) ([]string, error) {
	if s == nil || s.db == nil {
		return nil, ErrStoreUnavailable
	}

	const query = `SELECT ug.group_name
FROM user_groups ug
INNER JOIN auth_groups ag ON ag.name = ug.group_name
WHERE ug.user_id = ?
ORDER BY ug.group_name ASC`

	rows, err := s.db.QueryContext(ctx, query, userID)
	if err != nil {
		return nil, fmt.Errorf("querying user_groups: %w", err)
	}
	defer rows.Close()

	groups := make([]string, 0)
	for rows.Next() {
		var groupName string
		if err := rows.Scan(&groupName); err != nil {
			return nil, fmt.Errorf("scanning user_groups row: %w", err)
		}
		groupName = strings.TrimSpace(groupName)
		if groupName != "" {
			groups = append(groups, groupName)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating user_groups rows: %w", err)
	}
	return groups, nil
}

//------------------------------------------------------------------------------------
// Function: HashPasswordMD5
//------------------------------------------------------------------------------------
func HashPasswordMD5(password string) string {
	sum := md5.Sum([]byte(password))
	return hex.EncodeToString(sum[:])
}

//------------------------------------------------------------------------------------
// Function: VerifyPasswordMD5
//------------------------------------------------------------------------------------
func VerifyPasswordMD5(password, storedHash string) bool {
	expected := strings.ToLower(strings.TrimSpace(storedHash))
	if len(expected) != 32 {
		return false
	}
	actual := HashPasswordMD5(password)
	return subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) == 1
}
