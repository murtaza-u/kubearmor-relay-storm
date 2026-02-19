package storm

import "time"

// Config holds runtime settings for the relay storm server.
type Config struct {
	Addr      string
	AlertRPS  int
	LogRPS    int
	QueueSize int
	StatsInt  time.Duration
	TLSEn     bool
	BuildRPS  string
}
