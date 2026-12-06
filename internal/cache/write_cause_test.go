package cache_test

import (
	"context"
	"log/slog"
	"net/http"
	"syscall"
	"testing"
	"time"

	"github.com/alecthomas/assert/v2"
	"github.com/alecthomas/errors"

	"github.com/block/cachew/internal/cache"
	"github.com/block/cachew/internal/logging"
	"github.com/block/cachew/internal/s3client/s3clienttest"
)

type fullTierWriter struct{}

func (fullTierWriter) Write([]byte) (int, error) { return 0, syscall.ENOSPC }
func (fullTierWriter) Close() error              { return nil }
func (fullTierWriter) Abort(error) error         { return nil }

func TestTieredWriteCause(t *testing.T) {
	for _, test := range []struct {
		name string
		tier func(context.Context, *testing.T) cache.Cache
	}{
		{name: "Disk", tier: func(ctx context.Context, t *testing.T) cache.Cache {
			c, err := cache.NewDisk(ctx, cache.DiskConfig{Root: t.TempDir(), LimitMB: 64, MaxTTL: time.Hour})
			assert.NoError(t, err)
			return c
		}},
		{name: "Memory", tier: func(ctx context.Context, t *testing.T) cache.Cache {
			c, err := cache.NewMemory(ctx, cache.MemoryConfig{LimitMB: 64, MaxTTL: time.Hour})
			assert.NoError(t, err)
			return c
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, ctx := logging.Configure(t.Context(), logging.Config{Level: slog.LevelError})
			tier := test.tier(ctx, t)
			defer tier.Close()
			assertTierReportsWriteCause(ctx, t, tier)
		})
	}
}

func TestS3WriteCause(t *testing.T) {
	bucket := s3clienttest.Start(t)
	_, ctx := logging.Configure(t.Context(), logging.Config{Level: slog.LevelError})
	tier := newS3Cache(t, bucket)
	defer tier.Close()
	assertTierReportsWriteCause(ctx, t, tier)
}

func assertTierReportsWriteCause(ctx context.Context, t *testing.T, tier cache.Cache) {
	t.Helper()
	full := createFuncCache{Cache: cache.NoOpCache(), create: func(context.Context, cache.Key, http.Header, time.Duration, ...cache.Option) (cache.Writer, error) {
		return fullTierWriter{}, nil
	}}
	w, err := newTiered(ctx, full, tier).Create(ctx, cache.NewKey("full"), nil, time.Hour)
	assert.NoError(t, err)
	_, err = w.Write([]byte("data"))
	assert.True(t, errors.Is(err, syscall.ENOSPC), "want ENOSPC in %v", err)

	err = w.Close()
	assert.True(t, errors.Is(err, syscall.ENOSPC), "want the other tier to report ENOSPC, got %v", err)
	assert.True(t, errors.Is(err, context.Canceled), "want context.Canceled kept for callers that test for it, got %v", err)
}
