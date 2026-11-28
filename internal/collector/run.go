package collector

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/yourorg/soar/internal/actions"
	"github.com/yourorg/soar/internal/config"
	"github.com/yourorg/soar/internal/domain"
	"github.com/yourorg/soar/internal/ingest"
	"github.com/yourorg/soar/internal/platform"
	"github.com/yourorg/soar/internal/security"
	"github.com/yourorg/soar/internal/service"
	"github.com/yourorg/soar/internal/store/opensearch"
)

// Run polls the enabled pull sources until ctx is cancelled.
func Run(ctx context.Context, cfg config.Config, log *slog.Logger) error {
	osc := opensearch.Open(cfg)
	st := opensearch.NewStore(osc, cfg.IndexPrefix, opensearch.Options{})
	q, err := service.ConnectQueue(ctx, cfg, log, "soar-collector")
	if err != nil {
		return err
	}
	defer q.Close()

	host, _ := os.Hostname()
	ss, err := security.FromConfig(cfg.MasterKeyID, cfg.MasterKey, cfg.OldMasterKeys, st.Secrets, func(m string) { log.Warn(m) })
	if err != nil {
		return err
	}
	reg := ingest.NewRegistry(st, log, ss.Resolver())
	reg.Serves = ingest.IsPull
	// adapter "action" sources run connector actions through the Python runner, like the worker
	rc, err := platform.Runner(cfg)
	if err != nil {
		return err
	}
	var exec actions.Executor
	if rc != nil {
		defer rc.Close()
		exec = rc
	} else {
		log.Info("SOAR_RUNNER_ADDR is not set: sources with adapter action cannot run")
	}
	areg, err := platform.Registry(cfg, st, log, exec)
	if err != nil {
		return err
	}
	col := &Collector{Reg: reg, Q: q, St: st, Log: log, Secrets: ss.Resolver(), Owner: host + "-" + domain.NewULID(time.Now())[:8], Dirs: cfg.IngestDirs, CertDir: cfg.StreamCertsDir, Actions: areg}
	return service.RunRole(ctx, "collector", cfg, log, func(*http.ServeMux, *opensearch.Client) {},
		func(ctx context.Context) error { return reg.Run(ctx, 10*time.Second) },
		func(ctx context.Context) error { return col.Run(ctx) },
		func(ctx context.Context) error {
			return service.Every(ctx, 15*time.Second, func(ctx context.Context) { reg.ReportHealth(ctx, nil) })
		},
		func(ctx context.Context) error {
			bulk := opensearch.NewBulk(osc, opensearch.BulkConfig{})
			return service.Every(ctx, 30*time.Second, func(ctx context.Context) { reg.FlushCatalogs(ctx, bulk) })
		},
	)
}
