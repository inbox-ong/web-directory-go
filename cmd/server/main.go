// Command server runs the Directory web console.
package main

import (
	"context"
	"log/slog"
	"os"

	"github.com/inbox-ong/web-directory-go/internal/app"
	"github.com/inbox-ong/web-directory-go/internal/platform"
)

func main() {
	cfg, err := platform.LoadConfig("APP")
	if err != nil {
		slog.Error("invalid configuration", "error", err)
		os.Exit(1)
	}
	logger := platform.NewLogger(os.Stdout, cfg)
	apiURL := os.Getenv("DIRECTORY_API_URL")
	if apiURL == "" {
		apiURL = "http://localhost:8090" // directory-go's default local address
	}
	handler, err := app.New(cfg, apiURL, logger)
	if err != nil {
		logger.Error("application setup failed", "error", err)
		os.Exit(1)
	}
	logger.Info("starting server", "address", cfg.Addr(), "api", apiURL)
	if err := platform.Serve(context.Background(), cfg.Addr(), handler, cfg.ShutdownTimeout, logger); err != nil {
		logger.Error("server failed", "error", err)
		os.Exit(1)
	}
}
