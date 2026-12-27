package config

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	ol "github.com/TreyVanderpool/oliver-golib/logging"
	"gopkg.in/yaml.v3"
)

const (
	DefaultServerWSURL = "ws://localhost:11806"
	DefaultAppName     = "common_auth"
	DefaultStaticDir   = "web"
	DefaultLogLevel    = "info"
	DefaultLogPattern  = "%D %-5L %T:%-20.20F:%# %M\n"
	QueryParamLogging  = "_logging"

	DefaultJWTIssuer  = "common_auth"
	DefaultCookieName = "auth_token"
)

// CLIOptions holds the command-line parameters parsed at application startup.
type CLIOptions struct {
	ConfigPath  string
	WSURL       string
	AppName     string
	AppID       string
	StaticDir   string
	JWTSecret   string
	InsecureTLS bool
}

// AppConfig holds additional application properties loaded from the YAML configuration file.
type AppConfig struct {
	Logging  LoggingConfig   `yaml:"logging"`
	Auth     AuthConfig      `yaml:"auth"`
	Database DatabaseConfig  `yaml:"database"`
	MySQL    *DatabaseConfig `yaml:"mysql,omitempty"`
}

// DatabaseConfig defines MySQL database connection settings loaded from the YAML configuration file.
type DatabaseConfig struct {
	Host            string            `yaml:"host"`
	Port            int               `yaml:"port"`
	User            string            `yaml:"user"`
	Password        string            `yaml:"password"`
	Database        string            `yaml:"database"`
	Params          map[string]string `yaml:"params,omitempty"`
	MaxOpenConns    int               `yaml:"max_open_conns,omitempty"`
	MaxIdleConns    int               `yaml:"max_idle_conns,omitempty"`
	ConnMaxLifetime string            `yaml:"conn_max_lifetime,omitempty"`
	ConnTimeout     string            `yaml:"conn_timeout,omitempty"`
}

// AuthConfig defines JWT and cookie settings loaded from the YAML configuration file.
type AuthConfig struct {
	JWTSecret  string `yaml:"jwt_secret,omitempty"`
	JWTIssuer  string `yaml:"jwt_issuer,omitempty"`
	CookieName string `yaml:"cookie_name,omitempty"`
}

// LoggingConfig defines logger settings loaded from the YAML configuration file.
type LoggingConfig struct {
	Level          string `yaml:"level"`
	Pattern        string `yaml:"pattern"`
	TermPattern    string `yaml:"term_pattern,omitempty"`
	NonTermPattern string `yaml:"non_term_pattern,omitempty"`
	File           string `yaml:"file,omitempty"`
}

// loggerContextKey is the context key used to attach a per-request ol.ILogger.
type loggerContextKey struct{}

//------------------------------------------------------------------------------------
// Function: ResolvedDatabaseConfig
//------------------------------------------------------------------------------------
func (c AppConfig) ResolvedDatabaseConfig() DatabaseConfig {
	if c.Database.IsConfigured() {
		return c.Database
	}
	if c.MySQL != nil && c.MySQL.IsConfigured() {
		return *c.MySQL
	}
	return c.Database
}

//------------------------------------------------------------------------------------
// Function: IsConfigured
//------------------------------------------------------------------------------------
func (c DatabaseConfig) IsConfigured() bool {
	return strings.TrimSpace(c.Host) != "" ||
		strings.TrimSpace(c.User) != "" ||
		strings.TrimSpace(c.Password) != "" ||
		strings.TrimSpace(c.Database) != "" ||
		c.Port != 0
}

//------------------------------------------------------------------------------------
// Function: EnvOrDefault
//------------------------------------------------------------------------------------
func EnvOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

//------------------------------------------------------------------------------------
// Function: EnvBool
//------------------------------------------------------------------------------------
func EnvBool(key string) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	return v == "1" || v == "true" || v == "yes"
}

//------------------------------------------------------------------------------------
// Function: ParseFlags
//------------------------------------------------------------------------------------
func ParseFlags(fs *flag.FlagSet, args []string) (CLIOptions, error) {
	var opts CLIOptions
	fs.StringVar(&opts.ConfigPath, "config", EnvOrDefault("GARA_CONFIG", ""), "Path to YAML configuration file")
	fs.StringVar(&opts.WSURL, "ws-url", EnvOrDefault("GARA_WS_URL", DefaultServerWSURL), "Gara internal WebSocket server URL")
	fs.StringVar(&opts.AppName, "app", EnvOrDefault("GARA_APP_NAME", DefaultAppName), "Gara application name")
	fs.StringVar(&opts.AppID, "app-id", EnvOrDefault("GARA_APP_ID", ""), "Optional UUID sent as the app_id handshake header")
	fs.StringVar(&opts.StaticDir, "dir", EnvOrDefault("GARA_STATIC_DIR", DefaultStaticDir), "Directory containing static web assets")
	fs.StringVar(&opts.JWTSecret, "jwt-secret", EnvOrDefault("AUTH_JWT_SECRET", ""), "HMAC secret key used to sign JWT session tokens")
	fs.BoolVar(&opts.InsecureTLS, "insecure-tls", EnvBool("GARA_INSECURE_TLS"), "Skip TLS certificate verification for wss:// connections")
	if err := fs.Parse(args); err != nil {
		return CLIOptions{}, err
	}
	return opts, nil
}

//------------------------------------------------------------------------------------
// Function: LoadConfig
//------------------------------------------------------------------------------------
func LoadConfig(configPath string) (AppConfig, error) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return AppConfig{}, fmt.Errorf("reading config file: %w", err)
	}

	var cfg AppConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return AppConfig{}, fmt.Errorf("parsing yaml config: %w", err)
	}
	return cfg, nil
}

//------------------------------------------------------------------------------------
// Function: IsValidLogLevel
//------------------------------------------------------------------------------------
func IsValidLogLevel(level string) bool {
	switch strings.ToUpper(strings.TrimSpace(level)) {
	case "ERROR", "INFO", "DEBUG", "TRACE":
		return true
	default:
		return false
	}
}

//------------------------------------------------------------------------------------
// Function: InitLogger
//------------------------------------------------------------------------------------
func InitLogger(cfg LoggingConfig) (ol.ILogger, error) {
	level := strings.TrimSpace(cfg.Level)
	if level == "" {
		level = DefaultLogLevel
	}
	if !IsValidLogLevel(level) {
		return nil, fmt.Errorf("invalid logging level %q (expected error, info, debug, or trace)", level)
	}

	logger := ol.NewLogger(false)
	logger.SetLevel(level)

	if cfg.TermPattern != "" && cfg.NonTermPattern != "" {
		logger.SetPatterns(cfg.TermPattern, cfg.NonTermPattern)
	} else if cfg.Pattern != "" {
		logger.SetPattern(cfg.Pattern)
	} else {
		logger.SetPattern(DefaultLogPattern)
	}

	if logFile := strings.TrimSpace(cfg.File); logFile != "" {
		if err := logger.SetLogFile(logFile); err != nil {
			return nil, fmt.Errorf("setting log file %q: %w", logFile, err)
		}
	}

	return logger, nil
}

//------------------------------------------------------------------------------------
// Function: NewRequestLogger
//------------------------------------------------------------------------------------
func NewRequestLogger(baseLog ol.ILogger, rawQuery string) ol.ILogger {
	rawQuery = strings.TrimPrefix(rawQuery, "?")
	if rawQuery == "" {
		return baseLog
	}

	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		if baseLog != nil {
			baseLog.Error("failed to parse query string %q: %v", rawQuery, err)
		}
		return baseLog
	}

	level := strings.TrimSpace(values.Get(QueryParamLogging))
	if level == "" {
		return baseLog
	}

	if !IsValidLogLevel(level) {
		if baseLog != nil {
			baseLog.Error("invalid %s query parameter %q, using default logger", QueryParamLogging, level)
		}
		return baseLog
	}

	var reqLog ol.ILogger
	if baseLog != nil {
		reqLog = baseLog.Copy()
	} else {
		reqLog = ol.NewLogger(false)
		reqLog.SetPattern(DefaultLogPattern)
	}
	reqLog.SetLevel(level)
	return reqLog
}

//------------------------------------------------------------------------------------
// Function: WithRequestLogger
//------------------------------------------------------------------------------------
func WithRequestLogger(ctx context.Context, logger ol.ILogger) context.Context {
	return context.WithValue(ctx, loggerContextKey{}, logger)
}

//------------------------------------------------------------------------------------
// Function: RequestLogger
//------------------------------------------------------------------------------------
func RequestLogger(r *http.Request, fallback ol.ILogger) ol.ILogger {
	if r != nil {
		if logger, ok := r.Context().Value(loggerContextKey{}).(ol.ILogger); ok && logger != nil {
			return logger
		}
		if r.URL != nil {
			return NewRequestLogger(fallback, r.URL.RawQuery)
		}
	}
	return fallback
}
