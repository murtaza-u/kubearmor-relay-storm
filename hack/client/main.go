package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	pb "github.com/kubearmor/KubeArmor/protobuf"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

type cfg struct {
	addr     string
	stream   string
	filter   string
	printEvt bool
	statsInt time.Duration
}

func main() {
	cfg := parseFlags()

	ctx, stop := signal.NotifyContext(
		context.Background(),
		syscall.SIGINT,
		syscall.SIGTERM,
		os.Interrupt,
	)
	defer stop()

	conn, err := grpc.NewClient(
		cfg.addr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		slog.Error("failed to connect", "addr", cfg.addr, "err", err)
		os.Exit(1)
	}
	defer conn.Close()

	cl := pb.NewLogServiceClient(conn)

	if !healthCheck(ctx, cl) {
		os.Exit(1)
	}

	var alerts uint64
	var logs uint64
	var msgs uint64

	go printStats(ctx, cfg.statsInt, &alerts, &logs, &msgs)

	switch cfg.stream {
	case "alerts":
		watchAlerts(ctx, cl, cfg, &alerts)
	case "logs":
		watchLogs(ctx, cl, cfg, &logs)
	case "messages":
		watchMessages(ctx, cl, cfg, &msgs)
	case "all":
		errCh := make(chan error, 3)
		go func() { errCh <- watchAlerts(ctx, cl, cfg, &alerts) }()
		go func() { errCh <- watchLogs(ctx, cl, cfg, &logs) }()
		go func() { errCh <- watchMessages(ctx, cl, cfg, &msgs) }()
		select {
		case <-ctx.Done():
			slog.InfoContext(ctx, "stopped")
		case err := <-errCh:
			slog.ErrorContext(ctx, "stream failed", "err", err)
			os.Exit(1)
		}
	default:
		slog.Error("invalid stream", "stream", cfg.stream)
		os.Exit(1)
	}
}

func parseFlags() cfg {
	cfg := cfg{}
	flag.StringVar(&cfg.addr, "addr", "localhost:32767", "relay address")
	flag.StringVar(&cfg.stream, "stream", "logs", "alerts|logs|messages|all")
	flag.StringVar(&cfg.filter, "filter", "", "stream filter")
	flag.BoolVar(&cfg.printEvt, "print", false, "print received payload")
	flag.DurationVar(&cfg.statsInt, "stats-interval", 2*time.Second, "stats print interval")
	flag.Parse()

	cfg.stream = strings.ToLower(strings.TrimSpace(cfg.stream))
	cfg.filter = strings.TrimSpace(cfg.filter)
	if cfg.filter != "" {
		return cfg
	}

	switch cfg.stream {
	case "alerts":
		cfg.filter = "policy"
	case "logs":
		cfg.filter = "system"
	case "messages", "all":
		cfg.filter = "all"
	default:
		cfg.filter = "all"
	}

	return cfg
}

func healthCheck(ctx context.Context, cl pb.LogServiceClient) bool {
	nonce := int32(time.Now().UnixNano())
	out, err := cl.HealthCheck(ctx, &pb.NonceMessage{Nonce: nonce})
	if err != nil {
		slog.ErrorContext(ctx, "health check failed", "err", err)
		return false
	}
	if out.Retval != nonce {
		slog.ErrorContext(ctx,
			"health check mismatch",
			"sent", nonce,
			"recv", out.Retval,
		)
		return false
	}
	slog.InfoContext(ctx, "connected", "nonce", nonce)
	return true
}

func watchAlerts(ctx context.Context, cl pb.LogServiceClient, cfg cfg, n *uint64) error {
	in := &pb.RequestMessage{Filter: cfg.filter}
	st, err := cl.WatchAlerts(ctx, in)
	if err != nil {
		return fmt.Errorf("watch alerts: %w", err)
	}

	for {
		a, err := st.Recv()
		if err != nil {
			return fmt.Errorf("recv alert: %w", err)
		}
		atomic.AddUint64(n, 1)
		if cfg.printEvt {
			printPB(a)
		}
	}
}

func watchLogs(ctx context.Context, cl pb.LogServiceClient, cfg cfg, n *uint64) error {
	in := &pb.RequestMessage{Filter: cfg.filter}
	st, err := cl.WatchLogs(ctx, in)
	if err != nil {
		return fmt.Errorf("watch logs: %w", err)
	}

	for {
		l, err := st.Recv()
		if err != nil {
			return fmt.Errorf("recv log: %w", err)
		}
		atomic.AddUint64(n, 1)
		if cfg.printEvt {
			printPB(l)
		}
	}
}

func watchMessages(ctx context.Context, cl pb.LogServiceClient, cfg cfg, n *uint64) error {
	in := &pb.RequestMessage{Filter: cfg.filter}
	st, err := cl.WatchMessages(ctx, in)
	if err != nil {
		return fmt.Errorf("watch messages: %w", err)
	}

	for {
		m, err := st.Recv()
		if err != nil {
			return fmt.Errorf("recv message: %w", err)
		}
		atomic.AddUint64(n, 1)
		if cfg.printEvt {
			printPB(m)
		}
	}
}

func printPB(v proto.Message) {
	out, err := protojson.Marshal(v)
	if err != nil {
		slog.Warn("failed to marshal payload", "err", err)
		return
	}
	fmt.Println(string(out))
}

func printStats(ctx context.Context, d time.Duration, alerts, logs, msgs *uint64) {
	t := time.NewTicker(d)
	defer t.Stop()

	var pa uint64
	var pl uint64
	var pm uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			ca := atomic.LoadUint64(alerts)
			cl := atomic.LoadUint64(logs)
			cm := atomic.LoadUint64(msgs)

			sec := d.Seconds()
			ar := int64(float64(ca-pa) / sec)
			lr := int64(float64(cl-pl) / sec)
			mr := int64(float64(cm-pm) / sec)

			pa = ca
			pl = cl
			pm = cm

			slog.InfoContext(ctx,
				"client stats",
				"alerts_total", ca,
				"alerts_rate", ar,
				"logs_total", cl,
				"logs_rate", lr,
				"msgs_total", cm,
				"msgs_rate", mr,
			)
		}
	}
}
