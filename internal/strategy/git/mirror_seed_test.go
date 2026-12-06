package git_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alecthomas/assert/v2"

	"github.com/block/cachew/internal/cache"
	"github.com/block/cachew/internal/gitclone"
	"github.com/block/cachew/internal/githubapp"
	"github.com/block/cachew/internal/logging"
	"github.com/block/cachew/internal/metadatadb"
	"github.com/block/cachew/internal/strategy/git"
)

const seedUpstream = "https://github.com/org/repo"

func TestMirrorSnapshotBypassesLocalTiers(t *testing.T) {
	_, ctx := logging.Configure(t.Context(), logging.Config{})
	local, err := cache.NewMemory(ctx, cache.MemoryConfig{MaxTTL: time.Hour})
	assert.NoError(t, err)
	shared, err := cache.NewMemory(ctx, cache.MemoryConfig{MaxTTL: time.Hour})
	assert.NoError(t, err)
	tiered := cache.MaybeNewTiered(ctx, []cache.Cache{local, shared}, metadatadb.New(ctx, metadatadb.NewMemoryBackend()))
	t.Cleanup(func() { assert.NoError(t, tiered.Close()) })

	sourceRoot := filepath.Join(t.TempDir(), "mirrors")
	createTestMirrorRepo(t, filepath.Join(sourceRoot, "github.com", "org", "repo"))
	source, sourceRepo := newSeedStrategy(ctx, t, tiered, sourceRoot)
	assert.NoError(t, source.GenerateAndUploadMirrorSnapshot(ctx, sourceRepo))

	key := cache.NewKey(seedUpstream + ".mirror-snapshot")
	_, err = shared.Stat(ctx, key)
	assert.NoError(t, err)
	_, err = local.Stat(ctx, key)
	assert.True(t, os.IsNotExist(err), "generation must not write the seed to a local tier: %v", err)

	// A local copy, such as one an older pod back-filled, must not be what a
	// restore reads.
	w, err := local.Create(ctx, key, nil, time.Hour)
	assert.NoError(t, err)
	_, err = w.Write([]byte("not a seed archive"))
	assert.NoError(t, err)
	assert.NoError(t, w.Close())

	restored, restoredRepo := newSeedStrategy(ctx, t, tiered, filepath.Join(t.TempDir(), "mirrors"))
	assert.NoError(t, restored.RestoreMirrorSnapshot(ctx, restoredRepo))
	assert.Equal(t, revParse(t, sourceRepo.Path(), "HEAD"), revParse(t, restoredRepo.Path(), "HEAD"))
}

func newSeedStrategy(ctx context.Context, t *testing.T, c cache.Cache, mirrorRoot string) (*git.Strategy, *gitclone.Repository) {
	t.Helper()
	cm := fixtureMirrorManager(ctx, t, gitclone.Config{MirrorRoot: mirrorRoot})
	s, err := git.New(ctx, git.Config{}, newTestScheduler(ctx, t), c, newTestMux(), cm, func() (*githubapp.TokenManager, error) { return nil, nil }, newTestSpools(t)) //nolint:nilnil
	assert.NoError(t, err)
	waitForReady(t, s)
	manager, err := cm()
	assert.NoError(t, err)
	repo, err := manager.GetOrCreate(ctx, seedUpstream)
	assert.NoError(t, err)
	return s, repo
}

func revParse(t *testing.T, repoPath, rev string) string {
	t.Helper()
	output, err := exec.CommandContext(t.Context(), "git", "-C", repoPath, "rev-parse", rev).CombinedOutput()
	assert.NoError(t, err, string(output))
	return strings.TrimSpace(string(output))
}
