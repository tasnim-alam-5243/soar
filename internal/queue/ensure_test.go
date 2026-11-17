package queue

import (
	"context"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
)

// startJS runs JetStream without an explicit store limit, as the dev compose does: NATS then
// derives max_storage from the free disk when it starts.
func startJS(t *testing.T, dir string) *server.Server {
	t.Helper()
	s, err := server.NewServer(&server.Options{Port: -1, JetStream: true, StoreDir: dir, NoLog: true, NoSigs: true})
	if err != nil {
		t.Fatal(err)
	}
	go s.Start()
	if !s.ReadyForConnections(10 * time.Second) {
		t.Fatal("nats not ready")
	}
	return s
}

func ensureAll(url string, events, flow int64) error {
	c, err := Connect([]string{url}, "test")
	if err != nil {
		return err
	}
	defer c.Close()
	ctx := context.Background()
	if err := c.EnsureStreams(ctx, StreamOptions{EventsMaxBytes: events}); err != nil {
		return err
	}
	return c.EnsureFlowStreams(ctx, FlowOptions{MaxBytes: flow})
}

// After NATS restarts, re-creating an existing stream makes it count that stream's
// max_bytes twice against the limit derived from free disk. When the streams fill most of
// that limit, every role failed with "create stream STEPS: insufficient storage resources",
// none could connect, and the API answered 503 (seen 2026-11-16 after a reboot). Roles must
// update existing streams instead of re-creating them.
func TestEnsureStreamsAfterRestartWhenStreamsFillMostOfTheStorage(t *testing.T) {
	dir := t.TempDir()
	s := startJS(t, dir)
	jsz, err := s.Jsz(nil)
	if err != nil {
		t.Fatal(err)
	}
	limit := jsz.Config.MaxStore
	// EVENTS + STEPS + RESULTS fit the limit, but not with one flow stream counted twice
	flow := limit * 2 / 5
	events := limit - 2*flow - limit/50
	if events < 1<<20 {
		t.Skipf("free disk too small to size the streams (limit %d)", limit)
	}
	if err := ensureAll(s.ClientURL(), events, flow); err != nil {
		t.Fatalf("first start: %v", err)
	}
	s.Shutdown()
	s.WaitForShutdown()

	s = startJS(t, dir)
	t.Cleanup(func() { s.Shutdown(); s.WaitForShutdown() })
	for i := 0; i < 2; i++ {
		if err := ensureAll(s.ClientURL(), events, flow); err != nil {
			t.Fatalf("role start %d after the restart: %v", i+1, err)
		}
	}
}
