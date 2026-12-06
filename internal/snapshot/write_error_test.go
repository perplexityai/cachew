package snapshot_test

import (
	"context"
	"crypto/rand"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/alecthomas/assert/v2"
	"github.com/alecthomas/errors"

	"github.com/block/cachew/internal/cache"
	"github.com/block/cachew/internal/logging"
	"github.com/block/cachew/internal/snapshot"
)

// fullDiskCache accepts a create and then fails every write the way a full
// filesystem does.
type fullDiskCache struct{ cache.Cache }

func (fullDiskCache) Create(context.Context, cache.Key, http.Header, time.Duration, ...cache.Option) (cache.Writer, error) {
	return fullDiskWriter{}, nil
}

type fullDiskWriter struct{}

func (fullDiskWriter) Write([]byte) (int, error) { return 0, syscall.ENOSPC }
func (fullDiskWriter) Close() error              { return nil }
func (fullDiskWriter) Abort(error) error         { return nil }

func TestCreateReportsArchiveWriteError(t *testing.T) {
	_, ctx := logging.Configure(t.Context(), logging.Config{})
	srcDir := t.TempDir()
	// Incompressible data larger than a pipe buffer keeps zstd writing after
	// the first failed write, so zstd dies of a broken pipe as in production.
	data := make([]byte, 8<<20)
	_, err := rand.Read(data)
	assert.NoError(t, err)
	assert.NoError(t, os.WriteFile(filepath.Join(srcDir, "data"), data, 0o600))

	err = snapshot.Create(ctx, fullDiskCache{Cache: cache.NoOpCache()}, cache.NewKey("full"), srcDir, time.Hour, nil, 1)
	assert.True(t, errors.Is(err, syscall.ENOSPC), "want ENOSPC in %v", err)
}
