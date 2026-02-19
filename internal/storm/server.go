package storm

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	pb "github.com/kubearmor/KubeArmor/protobuf"
	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"
)

type alertSub struct {
	filter string
	ch     chan *pb.Alert
}

type logSub struct {
	filter string
	ch     chan *pb.Log
}

type relay struct {
	pb.UnimplementedLogServiceServer

	aID atomic.Uint64
	lID atomic.Uint64

	altMu sync.RWMutex
	logMu sync.RWMutex

	alts map[string]*alertSub
	logs map[string]*logSub

	altQ chan *pb.Alert
	logQ chan *pb.Log

	altGen atomic.Int64
	altDrp atomic.Int64
	logGen atomic.Int64
	logDrp atomic.Int64
}

type node struct {
	cluster string
	host    string
	ns      string
	pod     string
	cn      string
	img     string
}

type procSpec struct {
	cwd      string
	data     string
	enforcer string
	msg      string
	op       string
	policy   string
	proc     string
	res      string
	result   string
	src      string
	action   string
	severity string
	tags     string
}

type logSpec struct {
	typ    string
	op     string
	src    string
	res    string
	data   string
	result string
}

var nodes = []node{
	{
		cluster: "benchmarker",
		host:    "stressed-host",
		ns:      "accuknox-postgresql",
		pod:     "postgres-postgres-xkcm-0",
		cn:      "database",
		img:     "docker.io/percona/percona-postgresql-operator:2.5.0",
	},
	{
		cluster: "benchmarker",
		host:    "stressed-host",
		ns:      "accuknox-vault",
		pod:     "accuknox-vault-0",
		cn:      "vault",
		img:     "docker.io/hashicorp/vault:1.12.1",
	},
	{
		cluster: "benchmarker",
		host:    "stressed-host",
		ns:      "accuknox-divy",
		pod:     "celery-7f9b5bbf5f-qsplk",
		cn:      "celery-worker",
		img:     "956994857092.dkr.ecr.us-east-2.amazonaws.com/divy-backend:v3.3.25",
	},
	{
		cluster: "benchmarker",
		host:    "stressed-host",
		ns:      "accuknox-minio",
		pod:     "minio-647777bfb7-bb8vb",
		cn:      "minio",
		img:     "quay.io/minio/minio:latest",
	},
	{
		cluster: "benchmarker",
		host:    "stressed-host",
		ns:      "redis",
		pod:     "redis-master-0",
		cn:      "redis",
		img:     "public.ecr.aws/k9v9d5v2/redis:7.4.1-debian-12-r3",
	},
	{
		cluster: "benchmarker",
		host:    "stressed-host",
		ns:      "accuknox-ui",
		pod:     "frontend-server-7675987d74-hxwkp",
		cn:      "frontend-server",
		img:     "docker.io/library/nginx:latest",
	},
}

var alertSpecs = []procSpec{
	{
		cwd:      "/data/db/",
		data:     "syscall=SYS_EXECVE",
		enforcer: "eBPF Monitor",
		msg:      "Detected process execution",
		op:       "Process",
		policy:   "process-execution-monitoring",
		proc:     "/opt/percona/mongodb-healthcheck",
		res:      "/opt/percona/mongodb-healthcheck k8s readiness --component mongod",
		result:   "Passed",
		src:      "/var/lib/rancher/k3s/data/.../runc",
		action:   "Audit",
		severity: "3",
		tags:     "process,healthcheck,mongodb",
	},
	{
		cwd:      "/",
		data:     "syscall=SYS_EXECVE",
		enforcer: "eBPF Monitor",
		msg:      "Detected process execution",
		op:       "Process",
		policy:   "process-execution-monitoring",
		proc:     "/usr/bin/df",
		res:      "/usr/bin/df -kP /var/lib/rabbitmq/mnesia",
		result:   "Passed",
		src:      "/usr/bin/dash",
		action:   "Audit",
		severity: "2",
		tags:     "process,rabbitmq,filesystem",
	},
	{
		cwd:      "/spire-sidecar/",
		data:     "syscall=SYS_EXECVE",
		enforcer: "eBPF Monitor",
		msg:      "Detected process execution",
		op:       "Process",
		policy:   "process-execution-monitoring",
		proc:     "/bin/spire-server",
		res:      "/bin/spire-server entry show -spiffeID spiffe://accuknox.com/saas/agent",
		result:   "Passed",
		src:      "/spire-sidecar/sidecar",
		action:   "Audit",
		severity: "3",
		tags:     "process,spire,identity",
	},
	{
		cwd:      "/tmp",
		data:     "syscall=SYS_EXECVE",
		enforcer: "BPFLSM",
		msg:      "Shell execution blocked by policy",
		op:       "Process",
		policy:   "block-shell-in-container",
		proc:     "/bin/sh",
		res:      "/bin/sh -c cat /etc/shadow",
		result:   "Permission denied",
		src:      "/usr/bin/runc",
		action:   "Block",
		severity: "5",
		tags:     "MITRE,Execution,T1059",
	},
	{
		cwd:      "/worker",
		data:     "direction=egress protocol=tcp",
		enforcer: "BPFLSM",
		msg:      "Unexpected outbound network access",
		op:       "Network",
		policy:   "deny-external-curl",
		proc:     "/usr/bin/curl",
		res:      "tcp://198.51.100.42:443",
		result:   "Passed",
		src:      "/usr/bin/python3",
		action:   "Audit",
		severity: "4",
		tags:     "MITRE,CommandAndControl,T1071",
	},
	{
		cwd:      "/",
		data:     "syscall=openat flags=O_RDONLY",
		enforcer: "BPFLSM",
		msg:      "Attempt to read serviceaccount token",
		op:       "File",
		policy:   "protect-serviceaccount-token",
		proc:     "/bin/cat",
		res:      "/var/run/secrets/kubernetes.io/serviceaccount/token",
		result:   "Permission denied",
		src:      "/usr/local/bin/service",
		action:   "Block",
		severity: "5",
		tags:     "CredentialAccess,T1552",
	},
}

var fileLogSpecs = []logSpec{
	{
		typ:    "ContainerLog",
		op:     "File",
		src:    "/bin/vault",
		res:    "/vault/data/sys/token/id/_*.temp",
		data:   "action=Allow file_write vault_token_cache",
		result: "Passed",
	},
	{
		typ:    "ContainerLog",
		op:     "File",
		src:    "/usr/bin/pgbackrest",
		res:    "/pgdata/pg16/global/pg_control",
		data:   "action=Allow file_read postgres_control",
		result: "Passed",
	},
	{
		typ:    "ContainerLog",
		op:     "File",
		src:    "/usr/bin/pgbackrest",
		res:    "/pgdata/pgbackrest-spool/archive/db/out/*.ok",
		data:   "action=Allow file_write pgbackrest_spool",
		result: "Passed",
	},
	{
		typ:    "ContainerLog",
		op:     "File",
		src:    "/usr/bin/pgbackrest",
		res:    "/proc/benchmarker/fd",
		data:   "action=Allow file_open proc_fd",
		result: "Passed",
	},
}

var netLogSpecs = []logSpec{
	{
		typ:    "ContainerLog",
		op:     "Network",
		src:    "/usr/bin/python3.8",
		res:    "egress svc/minio-service:9000 proto=TCP",
		data:   "action=Allow nw_type=egress dest_ns=accuknox-minio",
		result: "Passed",
	},
	{
		typ:    "ContainerLog",
		op:     "Network",
		src:    "/usr/bin/minio",
		res:    "ingress deployment/celery:9000 proto=TCPv6",
		data:   "action=Allow nw_type=ingress src_ns=accuknox-divy",
		result: "Passed",
	},
	{
		typ:    "ContainerLog",
		op:     "Network",
		src:    "/usr/sbin/nginx",
		res:    "ingress deployment/istio-ingressgateway:80 proto=TCP",
		data:   "action=Allow nw_type=ingress dest_ns=istio-system",
		result: "Passed",
	},
}

var procLogSpecs = []logSpec{
	{
		typ:    "ContainerLog",
		op:     "Process",
		src:    "",
		res:    "/usr/bin/awk",
		data:   "action=Allow process_exec redis_aux",
		result: "Passed",
	},
	{
		typ:    "ContainerLog",
		op:     "Process",
		src:    "/usr/bin/bash",
		res:    "/usr/bin/awk",
		data:   "action=Allow process_exec shell_pipeline",
		result: "Passed",
	},
}

// Run starts the standalone relay-compatible gRPC server.
func Run(ctx context.Context, cfg Config) error {
	s := &relay{}
	s.alts = make(map[string]*alertSub)
	s.logs = make(map[string]*logSub)
	s.altQ = make(chan *pb.Alert, cfg.QueueSize)
	s.logQ = make(chan *pb.Log, cfg.QueueSize)

	return s.run(ctx, cfg)
}

func (s *relay) run(ctx context.Context, cfg Config) error {
	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.Addr, err)
	}
	defer ln.Close()

	kaep := keepalive.EnforcementPolicy{PermitWithoutStream: true}
	kasp := keepalive.ServerParameters{Time: 5 * time.Second}
	g := grpc.NewServer(
		grpc.KeepaliveEnforcementPolicy(kaep),
		grpc.KeepaliveParams(kasp),
	)
	pb.RegisterLogServiceServer(g, s)

	errCh := make(chan error, 1)
	go func() {
		errCh <- g.Serve(ln)
	}()

	go s.fanoutAlerts(ctx)
	go s.fanoutLogs(ctx)
	go s.emitAlerts(ctx, cfg.AlertRPS)
	go s.emitLogs(ctx, cfg.LogRPS)
	go s.logStats(ctx, cfg.StatsInt)

	slog.InfoContext(ctx,
		"relay storm server started",
		"grpc", cfg.Addr,
		"alert_rps", cfg.AlertRPS,
		"log_rps", cfg.LogRPS,
	)

	select {
	case <-ctx.Done():
		slog.InfoContext(ctx, "shutting down relay storm server")
		g.GracefulStop()
		return nil
	case err := <-errCh:
		if err == nil {
			return nil
		}
		return fmt.Errorf("grpc serve: %w", err)
	}
}

func (s *relay) HealthCheck(ctx context.Context, in *pb.NonceMessage) (*pb.ReplyMessage, error) {
	return &pb.ReplyMessage{Retval: in.Nonce}, nil
}

func (s *relay) WatchMessages(in *pb.RequestMessage, out pb.LogService_WatchMessagesServer) error {
	_ = in
	<-out.Context().Done()
	return nil
}

func (s *relay) WatchAlerts(in *pb.RequestMessage, out pb.LogService_WatchAlertsServer) error {
	if in.Filter != "all" && in.Filter != "policy" {
		return nil
	}

	id := fmt.Sprintf("a-%d", s.aID.Add(1))
	sb := &alertSub{filter: in.Filter, ch: make(chan *pb.Alert, 1000)}
	s.addAlt(id, sb)
	defer s.delAlt(id)

	ctx := out.Context()
	for {
		select {
		case <-ctx.Done():
			return nil
		case a := <-sb.ch:
			if err := out.Send(a); err != nil {
				return err
			}
		}
	}
}

func (s *relay) WatchLogs(in *pb.RequestMessage, out pb.LogService_WatchLogsServer) error {
	if in.Filter != "all" && in.Filter != "system" {
		return nil
	}

	id := fmt.Sprintf("l-%d", s.lID.Add(1))
	sb := &logSub{filter: in.Filter, ch: make(chan *pb.Log, 10000)}
	s.addLog(id, sb)
	defer s.delLog(id)

	ctx := out.Context()
	for {
		select {
		case <-ctx.Done():
			return nil
		case l := <-sb.ch:
			if err := out.Send(l); err != nil {
				return err
			}
		}
	}
}

func (s *relay) addAlt(id string, sb *alertSub) {
	s.altMu.Lock()
	s.alts[id] = sb
	s.altMu.Unlock()
}

func (s *relay) delAlt(id string) {
	s.altMu.Lock()
	delete(s.alts, id)
	s.altMu.Unlock()
}

func (s *relay) addLog(id string, sb *logSub) {
	s.logMu.Lock()
	s.logs[id] = sb
	s.logMu.Unlock()
}

func (s *relay) delLog(id string) {
	s.logMu.Lock()
	delete(s.logs, id)
	s.logMu.Unlock()
}

func (s *relay) fanoutAlerts(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case a := <-s.altQ:
			s.altMu.RLock()
			for _, sb := range s.alts {
				select {
				case sb.ch <- a:
				default:
				}
			}
			s.altMu.RUnlock()
		}
	}
}

func (s *relay) fanoutLogs(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case l := <-s.logQ:
			s.logMu.RLock()
			for _, sb := range s.logs {
				select {
				case sb.ch <- l:
				default:
				}
			}
			s.logMu.RUnlock()
		}
	}
}

func (s *relay) emitAlerts(ctx context.Context, rps int) {
	if rps <= 0 {
		return
	}

	tick := tickerForRPS(rps)
	defer tick.Stop()

	seq := int64(0)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			seq++
			a := s.nextAlert(seq)
			select {
			case s.altQ <- a:
				s.altGen.Add(1)
			default:
				s.altDrp.Add(1)
			}
		}
	}
}

func (s *relay) emitLogs(ctx context.Context, rps int) {
	if rps <= 0 {
		return
	}

	tick := tickerForRPS(rps)
	defer tick.Stop()

	seq := int64(0)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			seq++
			l := s.nextLog(seq)
			select {
			case s.logQ <- l:
				s.logGen.Add(1)
			default:
				s.logDrp.Add(1)
			}
		}
	}
}

func (s *relay) logStats(ctx context.Context, d time.Duration) {
	t := time.NewTicker(d)
	defer t.Stop()

	var pa, pda, pl, pdl int64
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			ca := s.altGen.Load()
			cda := s.altDrp.Load()
			cl := s.logGen.Load()
			cdl := s.logDrp.Load()

			sec := d.Seconds()
			ar := int64(float64(ca-pa) / sec)
			dar := int64(float64(cda-pda) / sec)
			lr := int64(float64(cl-pl) / sec)
			dlr := int64(float64(cdl-pdl) / sec)

			pa = ca
			pda = cda
			pl = cl
			pdl = cdl

			slog.InfoContext(
				ctx,
				"emit stats",
				"alert_emitted", ca,
				"alert_dropped", cda,
				"alert_rate", ar,
				"alert_drop_rate", dar,
				"log_emitted", cl,
				"log_dropped", cdl,
				"log_rate", lr,
				"log_drop_rate", dlr,
			)
		}
	}
}

func tickerForRPS(rps int) *time.Ticker {
	if rps <= 0 {
		return time.NewTicker(time.Second)
	}
	if rps >= int(time.Second) {
		return time.NewTicker(time.Nanosecond)
	}
	iv := time.Second / time.Duration(rps)
	if iv <= 0 {
		return time.NewTicker(time.Nanosecond)
	}
	return time.NewTicker(iv)
}

func (s *relay) nextAlert(seq int64) *pb.Alert {
	n := nodes[perm(seq, 3, len(nodes))]
	p := alertSpecs[perm(seq, 5, len(alertSpecs))]
	now := time.Now().UTC()

	a := &pb.Alert{}
	a.Timestamp = now.UnixNano()
	a.UpdatedTime = now.Format(time.RFC3339Nano)
	a.Type = "MatchedPolicy"
	a.ClusterName = n.cluster
	a.HostName = n.host
	a.NamespaceName = n.ns
	a.PodName = n.pod
	a.ContainerName = n.cn
	a.ContainerImage = n.img
	a.PolicyName = p.policy
	a.Severity = p.severity
	a.Tags = p.tags
	a.Message = p.msg
	a.Source = p.src
	a.Operation = p.op
	a.ProcessName = p.proc
	a.Resource = fmt.Sprintf("%s seq=%d", p.res, seq)
	a.Data = p.data
	a.Enforcer = p.enforcer
	a.Action = p.action
	a.Result = p.result
	a.Cwd = p.cwd
	return a
}

func (s *relay) nextLog(seq int64) *pb.Log {
	n := nodes[perm(seq, 7, len(nodes))]
	now := time.Now().UTC()
	sp := nextLogSpec(seq)

	l := &pb.Log{}
	l.Timestamp = now.UnixNano()
	l.UpdatedTime = now.Format(time.RFC3339Nano)
	l.ClusterName = n.cluster
	l.HostName = n.host
	l.NamespaceName = n.ns
	l.PodName = n.pod
	l.ContainerName = n.cn
	l.ContainerImage = n.img
	l.ProcessName = n.cn
	l.Type = sp.typ
	l.Source = sp.src
	l.Operation = sp.op
	l.Resource = fmt.Sprintf("%s seq=%d", sp.res, seq)
	l.Data = fmt.Sprintf("%s ts=%d", sp.data, now.Unix())
	l.Result = sp.result
	return l
}

func perm(seq int64, mul, n int) int {
	if n <= 1 {
		return 0
	}
	v := (seq * int64(mul)) + (seq / 3)
	if v < 0 {
		v = -v
	}
	return int(v % int64(n))
}

func nextLogSpec(seq int64) logSpec {
	v := perm(seq, 11, 100)
	if v < 85 {
		return fileLogSpecs[perm(seq, 13, len(fileLogSpecs))]
	}
	if v < 95 {
		return netLogSpecs[perm(seq, 17, len(netLogSpecs))]
	}
	return procLogSpecs[perm(seq, 19, len(procLogSpecs))]
}
