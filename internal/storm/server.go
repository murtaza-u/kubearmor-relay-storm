package storm

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strings"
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
	nodeID  string
	ns      string
	pod     string
	cn      string
	img     string
	id      string
	labels  string
	owner   owner
}

type owner struct {
	ref  string
	name string
	ns   string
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
	parent string
	proc   string
	res    string
	data   string
	cwd    string
	tty    string
	result string
}

var nodes = []node{
	{
		cluster: "benchmarker",
		host:    "stressed-host",
		nodeID:  "node-stressed-host-a",
		ns:      "accuknox-postgresql",
		pod:     "postgres-postgres-xkcm-0",
		cn:      "database",
		img:     "docker.io/percona/percona-postgresql-operator:2.5.0",
		id:      "cid-postgres-postgres-xkcm-0",
		labels:  "app=postgres",
		owner: owner{
			ref:  "StatefulSet",
			name: "postgres-postgres-xkcm",
			ns:   "accuknox-postgresql",
		},
	},
	{
		cluster: "benchmarker",
		host:    "stressed-host",
		nodeID:  "node-stressed-host-b",
		ns:      "accuknox-vault",
		pod:     "accuknox-vault-0",
		cn:      "vault",
		img:     "docker.io/hashicorp/vault:1.12.1",
		id:      "cid-accuknox-vault-0",
		labels:  "app=vault",
		owner: owner{
			ref:  "StatefulSet",
			name: "accuknox-vault",
			ns:   "accuknox-vault",
		},
	},
	{
		cluster: "benchmarker",
		host:    "stressed-host",
		nodeID:  "node-stressed-host-c",
		ns:      "accuknox-divy",
		pod:     "celery-7f9b5bbf5f-qsplk",
		cn:      "celery-worker",
		img:     "956994857092.dkr.ecr.us-east-2.amazonaws.com/divy-backend:v3.3.25",
		id:      "cid-celery-7f9b5bbf5f-qsplk",
		labels:  "app=celery-worker",
		owner: owner{
			ref:  "Deployment",
			name: "celery",
			ns:   "accuknox-divy",
		},
	},
	{
		cluster: "benchmarker",
		host:    "stressed-host",
		nodeID:  "node-stressed-host-d",
		ns:      "accuknox-minio",
		pod:     "minio-647777bfb7-bb8vb",
		cn:      "minio",
		img:     "quay.io/minio/minio:latest",
		id:      "cid-minio-647777bfb7-bb8vb",
		labels:  "app=minio",
		owner: owner{
			ref:  "Deployment",
			name: "minio",
			ns:   "accuknox-minio",
		},
	},
	{
		cluster: "benchmarker",
		host:    "stressed-host",
		nodeID:  "node-stressed-host-e",
		ns:      "redis",
		pod:     "redis-master-0",
		cn:      "redis",
		img:     "public.ecr.aws/k9v9d5v2/redis:7.4.1-debian-12-r3",
		id:      "cid-redis-master-0",
		labels:  "app=redis",
		owner: owner{
			ref:  "StatefulSet",
			name: "redis-master",
			ns:   "redis",
		},
	},
	{
		cluster: "benchmarker",
		host:    "stressed-host",
		nodeID:  "node-stressed-host-f",
		ns:      "accuknox-ui",
		pod:     "frontend-server-7675987d74-hxwkp",
		cn:      "frontend-server",
		img:     "docker.io/library/nginx:latest",
		id:      "cid-frontend-server-7675987d74-hxwkp",
		labels:  "app=frontend-server",
		owner: owner{
			ref:  "Deployment",
			name: "frontend-server",
			ns:   "accuknox-ui",
		},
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
		parent: "/usr/sbin/vault",
		proc:   "/bin/vault",
		res:    "/vault/data/sys/token/id/_*.temp",
		data:   "syscall=openat flags=O_WRONLY action=Allow",
		cwd:    "/vault",
		result: "Passed",
	},
	{
		typ:    "ContainerLog",
		op:     "File",
		src:    "/usr/bin/pgbackrest",
		parent: "/usr/bin/bash",
		proc:   "/usr/bin/pgbackrest",
		res:    "/pgdata/pg16/global/pg_control",
		data:   "syscall=openat flags=O_RDONLY action=Allow",
		cwd:    "/pgdata",
		result: "Passed",
	},
	{
		typ:    "ContainerLog",
		op:     "File",
		src:    "/usr/bin/pgbackrest",
		parent: "/usr/bin/bash",
		proc:   "/usr/bin/pgbackrest",
		res:    "/pgdata/pgbackrest-spool/archive/db/out/*.ok",
		data:   "syscall=openat flags=O_WRONLY action=Allow",
		cwd:    "/pgdata",
		result: "Passed",
	},
	{
		typ:    "ContainerLog",
		op:     "File",
		src:    "/usr/bin/pgbackrest",
		parent: "/usr/bin/bash",
		proc:   "/usr/bin/pgbackrest",
		res:    "/proc/benchmarker/fd",
		data:   "syscall=openat flags=O_RDONLY action=Allow",
		cwd:    "/",
		result: "Passed",
	},
}

var netLogSpecs = []logSpec{
	{
		typ:    "ContainerLog",
		op:     "Network",
		src:    "/usr/bin/python3.8",
		parent: "/usr/bin/bash",
		proc:   "/usr/bin/python3.8",
		res:    "remoteip=10.0.12.42 port=9000 protocol=TCP",
		data:   "kprobe=tcp_connect domain=AF_INET action=Allow nw_type=egress dest_ns=accuknox-minio",
		cwd:    "/app",
		result: "Passed",
	},
	{
		typ:    "ContainerLog",
		op:     "Network",
		src:    "/usr/bin/minio",
		parent: "/usr/bin/bash",
		proc:   "/usr/bin/minio",
		res:    "remoteip=2001:db8::42 port=9000 protocol=TCPv6",
		data:   "kprobe=tcp_accept domain=AF_INET6 action=Allow nw_type=ingress src_ns=accuknox-divy",
		cwd:    "/data",
		result: "Passed",
	},
	{
		typ:    "ContainerLog",
		op:     "Network",
		src:    "/usr/sbin/nginx",
		parent: "/usr/sbin/nginx",
		proc:   "/usr/sbin/nginx",
		res:    "remoteip=192.0.2.15 port=80 protocol=TCP",
		data:   "kprobe=tcp_accept domain=AF_INET action=Allow nw_type=ingress dest_ns=istio-system",
		cwd:    "/etc/nginx",
		result: "Passed",
	},
}

var procLogSpecs = []logSpec{
	{
		typ:    "ContainerLog",
		op:     "Process",
		src:    "/usr/sbin/redis-server",
		parent: "/usr/sbin/redis-server",
		proc:   "/usr/bin/awk",
		res:    "/usr/bin/awk",
		data:   "syscall=execve action=Allow",
		cwd:    "/data",
		result: "Passed",
	},
	{
		typ:    "ContainerLog",
		op:     "Process",
		src:    "/usr/bin/bash",
		parent: "/usr/bin/bash",
		proc:   "/usr/bin/awk",
		res:    "/usr/bin/awk",
		data:   "syscall=execve action=Allow",
		cwd:    "/tmp",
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
	ts := now.Unix()

	a := &pb.Alert{}
	a.Timestamp = ts
	a.UpdatedTime = now.Format(time.RFC3339Nano)
	a.Type = "MatchedPolicy"
	a.ClusterName = n.cluster
	a.HostName = n.host
	a.NamespaceName = n.ns
	a.Owner = &pb.Podowner{
		Ref:       n.owner.ref,
		Name:      n.owner.name,
		Namespace: n.owner.ns,
	}
	a.PodName = n.pod
	a.Labels = n.labels
	a.ContainerID = n.id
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
	a.EventData = map[string]string{
		"action":      p.action,
		"enforcer":    p.enforcer,
		"message":     p.msg,
		"policy_name": p.policy,
		"severity":    p.severity,
		"tags":        p.tags,
	}
	return a
}

func (s *relay) nextLog(seq int64) *pb.Log {
	n := nodes[perm(seq, 7, len(nodes))]
	now := time.Now().UTC()
	ts := now.Unix()
	sp := nextLogSpec(seq)

	l := &pb.Log{}
	l.Timestamp = ts
	l.UpdatedTime = now.Format(time.RFC3339Nano)
	l.ClusterName = n.cluster
	l.HostName = n.host
	l.NodeID = n.nodeID
	l.NamespaceName = n.ns
	l.Owner = &pb.Podowner{
		Ref:       n.owner.ref,
		Name:      n.owner.name,
		Namespace: n.owner.ns,
	}
	l.PodName = n.pod
	l.Labels = n.labels
	l.ContainerID = n.id
	l.ContainerName = n.cn
	l.ContainerImage = n.img
	l.ParentProcessName = sp.parent
	if sp.proc != "" {
		l.ProcessName = sp.proc
	} else if sp.src != "" {
		l.ProcessName = sp.src
	} else {
		l.ProcessName = n.cn
	}
	l.HostPPID = 1
	l.HostPID = int32(2000 + (seq % 20000))
	l.PPID = int32(100 + (seq % 200))
	l.PID = int32(1000 + (seq % 20000))
	l.UID = int32(1000 + (seq % 2000))
	l.Type = sp.typ
	l.Source = sp.src
	l.Operation = sp.op
	l.Resource = sp.res
	l.Data = sp.data
	l.Cwd = sp.cwd
	l.TTY = sp.tty
	l.Result = sp.result
	l.EventData = mergeEventData(sp.op, l.Data, l.Resource)
	l.ExecEvent = &pb.ExecEvent{
		ExecID:         fmt.Sprintf("exec-%d", seq),
		ExecutableName: l.ProcessName,
	}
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

func mergeEventData(op, data, res string) map[string]string {
	merged := parseDataString(data)
	if op != "Network" || res == "" {
		return merged
	}
	if merged == nil {
		return parseDataString(res)
	}
	for k, v := range parseDataString(res) {
		merged[k] = v
	}
	return merged
}

func parseDataString(data string) map[string]string {
	if data == "" {
		return nil
	}

	result := make(map[string]string)
	for _, pair := range strings.Fields(data) {
		if !strings.Contains(pair, "=") {
			continue
		}
		parts := strings.SplitN(pair, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := parts[0]
		if len(key) > 0 {
			key = strings.ToUpper(key[:1]) + key[1:]
		}
		result[key] = parts[1]
	}
	return result
}
