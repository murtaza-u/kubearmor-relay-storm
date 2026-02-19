Standalone gRPC server compatible with KubeArmor relay `LogService`. It does
not connect to KubeArmor.

It emits synthetic KubeArmor alerts/logs at a fixed RPS that is set at build
time.

## Build-time RPS model

RPS is embedded at build time using linker flags. The value controls both
alert and log streams.

```bash
go build -ldflags "-X main.buildRPS=100" -o bin/kubearmor-relay-storm ./cmd/kubearmor-relay-storm
```

## Test client

```bash
go run ./hack/client --stream logs
go run ./hack/client --stream alerts
go run ./hack/client --stream all --stats-interval 1s
go run ./hack/client --stream logs --print
```
