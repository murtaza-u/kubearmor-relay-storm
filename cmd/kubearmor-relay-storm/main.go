package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/murtaza-u/kubearmor-relay-storm/internal/storm"
)

var buildRPS = "100"

func main() {
	cfg, err := parseFlags()
	if err != nil {
		slog.Error("invalid flags", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(
		context.Background(),
		syscall.SIGINT,
		syscall.SIGTERM,
		os.Interrupt,
	)
	defer stop()

	if err := storm.Run(ctx, cfg); err != nil {
		slog.ErrorContext(ctx, "server stopped with error", "err", err)
		os.Exit(1)
	}
}

func parseFlags() (storm.Config, error) {
	cfg := storm.Config{
		Addr:      ":32767",
		QueueSize: 20000,
		StatsInt:  5 * time.Second,
	}

	flag.BoolVar(&cfg.TLSEn, "tlsEnabled", false, "no-op compatibility flag")
	flag.Parse()

	rps, err := strconv.Atoi(buildRPS)
	if err != nil || rps <= 0 {
		return cfg, errors.New("invalid build RPS value")
	}

	cfg.BuildRPS = buildRPS
	cfg.AlertRPS = rps
	cfg.LogRPS = rps

	if cfg.QueueSize <= 0 {
		return cfg, errors.New("queue-size must be > 0")
	}
	if cfg.StatsInt <= 0 {
		return cfg, errors.New("stats-interval must be > 0")
	}

	return cfg, nil
}
