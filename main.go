package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"common_auth/internal/auth"
	"common_auth/internal/config"
	"common_auth/internal/server"
	"common_auth/internal/store"

	gara "github.com/TreyVanderpool/gara_go_lib"
	oinit "github.com/TreyVanderpool/oliver-golib/init"
	ol "github.com/TreyVanderpool/oliver-golib/logging"
)

var (
	Log    ol.ILogger
	Config config.AppConfig
)

//------------------------------------------------------------------------------------
// Function: main
//------------------------------------------------------------------------------------
func main() {
	// Initialize Logger with default settings to ensure logging is available during startup
	Log = oinit.Init(oinit.INIT_LOG, "error").(ol.ILogger)
	Log.SetPatterns("%M\n", config.DefaultLogPattern)

	opts, err := config.ParseFlags(flag.CommandLine, os.Args[1:])
	if err != nil {
		Log.Error("failed to parse command-line flags: %v", err)
		os.Exit(1)
	}

	configPath := strings.TrimSpace(opts.ConfigPath)
	if configPath == "" {
		Log.Error("config yaml file is required (-config or GARA_CONFIG) for mysql database connection settings")
		os.Exit(1)
	}

	cfg, err := config.LoadConfig(configPath)
	if err != nil {
		Log.Error("failed to load config %q: %v", configPath, err)
		os.Exit(1)
	}
	Config = cfg

	Log, err = config.InitLogger(Config.Logging)
	if err != nil {
		Log.Error("failed to initialize logger: %v", err)
		os.Exit(1)
	}

	dbCfg := Config.ResolvedDatabaseConfig()
	authStore, err := store.OpenMySQLAuthStore(context.Background(), dbCfg)
	if err != nil {
		Log.Error("failed to initialize mysql database connection: %v", err)
		os.Exit(1)
	}
	defer func() {
		if closeErr := authStore.Close(); closeErr != nil {
			Log.Error("failed to close mysql database connection: %v", closeErr)
		}
	}()

	dbPort := dbCfg.Port
	if dbPort == 0 {
		dbPort = store.DefaultMySQLPort
	}
	Log.Info("connected to mysql database %s@%s:%d/%s", strings.TrimSpace(dbCfg.User), strings.TrimSpace(dbCfg.Host), dbPort, strings.TrimSpace(dbCfg.Database))

	authCfg := Config.Auth
	if strings.TrimSpace(opts.JWTSecret) != "" {
		authCfg.JWTSecret = opts.JWTSecret
	}
	authSvc := auth.NewService(authCfg, authStore)

	absDir, err := filepath.Abs(opts.StaticDir)
	if err != nil {
		Log.Error("failed to resolve static directory %q: %v", opts.StaticDir, err)
		os.Exit(1)
	}

	info, err := os.Stat(absDir)
	if err != nil {
		Log.Error("static directory %q is not accessible: %v", absDir, err)
		os.Exit(1)
	}
	if !info.IsDir() {
		Log.Error("static path %q is not a directory", absDir)
		os.Exit(1)
	}

	var tlsCfg *tls.Config
	if opts.InsecureTLS {
		tlsCfg = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
		}
	}

	client, err := gara.New(gara.Config{
		ServerWSURL:     opts.WSURL,
		AppName:         opts.AppName,
		AppID:           opts.AppID,
		TLSClientConfig: tlsCfg,
		Handler:         server.NewAppHandler(os.DirFS(absDir), authSvc, Log),
	})
	if err != nil {
		Log.Error("failed to create gara client: %v", err)
		os.Exit(1)
	}

	Log.Info("loaded config from %s", configPath)
	Log.Info("starting %s (ws=%s, dir=%s)", opts.AppName, opts.WSURL, absDir)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := client.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		Log.Error("gara client stopped with error: %v", err)
		os.Exit(1)
	}
	Log.Info("%s stopped cleanly", opts.AppName)
}
