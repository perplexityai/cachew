package git_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alecthomas/assert/v2"

	"github.com/block/cachew/internal/gitclone"
	"github.com/block/cachew/internal/githubapp"
	"github.com/block/cachew/internal/logging"
	"github.com/block/cachew/internal/strategy/git"
)

type infoRefsTransport struct {
	hits atomic.Int32
}

// RoundTrip records proxy requests and returns a response that identifies the upstream path.
func (t *infoRefsTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.hits.Add(1)
	body := "proxied-info-refs"
	return &http.Response{
		StatusCode:    http.StatusOK,
		Status:        http.StatusText(http.StatusOK),
		Header:        make(http.Header),
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}, nil
}

type infoRefsFixture struct {
	ctx          context.Context
	handler      http.Handler
	uploadPack   http.Handler
	transport    *infoRefsTransport
	logs         *bytes.Buffer
	upstreamPath string
	workPath     string
	mirrorPath   string
}

func newInfoRefsFixture(t *testing.T) *infoRefsFixture {
	t.Helper()
	return newInfoRefsFixtureWithConfig(t, git.Config{})
}

func newInfoRefsFixtureWithConfig(t *testing.T, config git.Config) *infoRefsFixture {
	t.Helper()
	return newInfoRefsFixtureWithCloneConfig(t, config, gitclone.Config{})
}

func newInfoRefsFixtureWithCloneConfig(t *testing.T, config git.Config, cloneConfig gitclone.Config) *infoRefsFixture {
	t.Helper()

	tmpDir := t.TempDir()
	upstreamPath := filepath.Join(tmpDir, "upstream.git")
	workPath := filepath.Join(tmpDir, "work")
	mirrorRoot := filepath.Join(tmpDir, "mirrors")
	mirrorPath := filepath.Join(mirrorRoot, "example.test", "org", "repo")

	runInfoRefsGit(t, "init", "--bare", upstreamPath)
	runInfoRefsGit(t, "clone", upstreamPath, workPath)
	runInfoRefsGit(t, "-C", workPath, "config", "user.email", "test@test.com")
	runInfoRefsGit(t, "-C", workPath, "config", "user.name", "Test")
	assert.NoError(t, os.WriteFile(filepath.Join(workPath, "file.txt"), []byte("initial"), 0o644))
	runInfoRefsGit(t, "-C", workPath, "add", "file.txt")
	runInfoRefsGit(t, "-C", workPath, "commit", "-m", "initial")
	runInfoRefsGit(t, "-C", workPath, "push", "origin", "HEAD:main")
	runInfoRefsGit(t, "-C", upstreamPath, "symbolic-ref", "HEAD", "refs/heads/main")

	logs := &bytes.Buffer{}
	logger := slog.New(slog.NewJSONHandler(logs, nil))
	ctx := logging.ContextWithLogger(t.Context(), logger)
	mux := newTestMux()
	cloneConfig.MirrorRoot = mirrorRoot
	manager := gitclone.NewManagerProvider(ctx, cloneConfig, nil)
	strategy, err := git.New(ctx, config, newTestScheduler(ctx, t), nil, mux, manager,
		func() (*githubapp.TokenManager, error) { return nil, nil }, newTestSpools(t)) //nolint:nilnil
	assert.NoError(t, err)
	waitForReady(t, strategy)
	runInfoRefsGit(t, "clone", "--mirror", upstreamPath, mirrorPath)
	cm, err := manager()
	assert.NoError(t, err)
	_, err = cm.GetOrCreate(ctx, "https://example.test/org/repo")
	assert.NoError(t, err)
	runInfoRefsGit(t, "-C", mirrorPath, "config", "remote.origin.url", upstreamPath)

	transport := &infoRefsTransport{}
	strategy.SetHTTPTransport(transport)
	handler := mux.handlers["GET /git/{host}/{path...}"]
	assert.NotZero(t, handler)
	uploadPack := mux.handlers["POST /git/{host}/{path...}"]
	assert.NotZero(t, uploadPack)

	return &infoRefsFixture{
		ctx:          ctx,
		handler:      handler,
		uploadPack:   uploadPack,
		transport:    transport,
		logs:         logs,
		upstreamPath: upstreamPath,
		workPath:     workPath,
		mirrorPath:   mirrorPath,
	}
}

func runInfoRefsGit(t *testing.T, args ...string) string {
	t.Helper()
	output, err := exec.Command("git", args...).CombinedOutput()
	assert.NoError(t, err, string(output))
	return strings.TrimSpace(string(output))
}

func setInfoRefsLsRemote(t *testing.T, target string, fail bool) {
	t.Helper()
	realGit, err := exec.LookPath("git")
	assert.NoError(t, err)
	wrapperDir := t.TempDir()
	wrapper := filepath.Join(wrapperDir, "git")
	lsRemote := fmt.Sprintf("exec %q ls-remote %q", realGit, target)
	if fail {
		lsRemote = `echo "ls-remote failed" >&2
  exit 1`
	}
	script := fmt.Sprintf(`#!/bin/sh
if echo " $* " | grep -q ' ls-remote '; then
  %s
fi
exec %q "$@"
`, lsRemote, realGit)
	assert.NoError(t, os.WriteFile(wrapper, []byte(script), 0o755))
	t.Setenv("PATH", wrapperDir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func (f *infoRefsFixture) request(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(f.ctx, http.MethodGet,
		"/git/example.test/org/repo/info/refs?service=git-upload-pack", nil)
	req.SetPathValue("host", "example.test")
	req.SetPathValue("path", "org/repo/info/refs")
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, req)
	return w
}

func (f *infoRefsFixture) requestLsRefs(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(f.ctx, http.MethodPost,
		"/git/example.test/org/repo/git-upload-pack", strings.NewReader("0014command=ls-refs\n0000"))
	req.Header.Set("Git-Protocol", "version=2")
	req.SetPathValue("host", "example.test")
	req.SetPathValue("path", "org/repo/git-upload-pack")
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, req)
	return w
}

func (f *infoRefsFixture) commitUpstream(t *testing.T) string {
	t.Helper()
	assert.NoError(t, os.WriteFile(filepath.Join(f.workPath, "file.txt"), []byte("updated"), 0o644))
	runInfoRefsGit(t, "-C", f.workPath, "commit", "-am", "updated")
	runInfoRefsGit(t, "-C", f.workPath, "push", "origin", "HEAD:main")
	return runInfoRefsGit(t, "-C", f.workPath, "rev-parse", "HEAD")
}

func TestInfoRefsCheckErrorForwardsUpstream(t *testing.T) {
	fixture := newInfoRefsFixture(t)
	setInfoRefsLsRemote(t, "", true)

	w := fixture.request(t)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "proxied-info-refs", w.Body.String())
	assert.Equal(t, int32(1), fixture.transport.hits.Load())
	assert.Contains(t, fixture.logs.String(), "Failed to check refs freshness, forwarding to upstream")
	assert.Contains(t, fixture.logs.String(), "check upstream refs")
}

func TestLsRefsCheckErrorForwardsUpstream(t *testing.T) {
	fixture := newInfoRefsFixture(t)
	setInfoRefsLsRemote(t, "", true)

	w := fixture.requestLsRefs(t)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "proxied-info-refs", w.Body.String())
	assert.Equal(t, int32(1), fixture.transport.hits.Load())
	assert.Contains(t, fixture.logs.String(), "Failed to check refs freshness, forwarding to upstream")
}

func TestInfoRefsStaleForwardsAndFetches(t *testing.T) {
	fixture := newInfoRefsFixture(t)
	setInfoRefsLsRemote(t, fixture.upstreamPath, false)
	wantSHA := fixture.commitUpstream(t)

	w := fixture.request(t)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "proxied-info-refs", w.Body.String())
	assert.Equal(t, int32(1), fixture.transport.hits.Load())

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if runInfoRefsGit(t, "-C", fixture.mirrorPath, "rev-parse", "refs/heads/main") == wantSHA {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("mirror did not fetch %s", wantSHA)
}

func TestInfoRefsFreshServesMirrorAndCachesCheck(t *testing.T) {
	fixture := newInfoRefsFixture(t)
	setInfoRefsLsRemote(t, fixture.upstreamPath, false)

	w := fixture.request(t)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, int32(0), fixture.transport.hits.Load())
	assert.Contains(t, w.Header().Get("Content-Type"), "application/x-git-upload-pack-advertisement")
	assert.NotEqual(t, "proxied-info-refs", w.Body.String())

	assert.NoError(t, os.Rename(fixture.upstreamPath, fixture.upstreamPath+".unavailable"))
	w = fixture.request(t)
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, int32(0), fixture.transport.hits.Load())
	assert.Contains(t, w.Header().Get("Content-Type"), "application/x-git-upload-pack-advertisement")
}

// newClientFallbackFixture checks refs on every advertisement, so each request
// exercises the upstream check rather than a cached result.
func newClientFallbackFixture(t *testing.T, configure func(*git.RepositoryConfig)) *infoRefsFixture {
	t.Helper()
	repo := git.RepositoryConfig{
		Name:           "example.test/org/repo",
		ClientFallback: true,
		FreshRefs:      []string{"refs/heads/main"},
		MaxStaleness:   time.Minute,
	}
	if configure != nil {
		configure(&repo)
	}
	return newInfoRefsFixtureWithCloneConfig(t, git.Config{Repositories: []git.RepositoryConfig{repo}},
		gitclone.Config{RefCheckInterval: time.Nanosecond})
}

// setCountingGit routes ls-remote to target and appends a line to the returned
// file for every fetch, delaying each fetch so concurrent requests overlap it.
func setCountingGit(t *testing.T, target string) string {
	t.Helper()
	realGit, err := exec.LookPath("git")
	assert.NoError(t, err)
	dir := t.TempDir()
	fetches := filepath.Join(dir, "fetches")
	script := fmt.Sprintf(`#!/bin/sh
if echo " $* " | grep -q ' ls-remote '; then
  exec %[1]q ls-remote %[2]q
fi
if echo " $* " | grep -q ' fetch '; then
  echo fetch >> %[3]q
  sleep 0.5
fi
exec %[1]q "$@"
`, realGit, target, fetches)
	assert.NoError(t, os.WriteFile(filepath.Join(dir, "git"), []byte(script), 0o755))
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return fetches
}

func countLines(t *testing.T, path string) int {
	t.Helper()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return 0
	}
	assert.NoError(t, err)
	return strings.Count(string(data), "\n")
}

func (f *infoRefsFixture) requestReceivePack(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(f.ctx, http.MethodPost,
		"/git/example.test/org/repo/git-receive-pack", strings.NewReader("0000"))
	req.SetPathValue("host", "example.test")
	req.SetPathValue("path", "org/repo/git-receive-pack")
	w := httptest.NewRecorder()
	f.uploadPack.ServeHTTP(w, req)
	return w
}

func (f *infoRefsFixture) requestV2LsRefs(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	body := pkt("command=ls-refs\n") + "0001" + pkt("ref-prefix refs/heads/\n") + "0000"
	req := httptest.NewRequestWithContext(f.ctx, http.MethodPost,
		"/git/example.test/org/repo/git-upload-pack", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-git-upload-pack-request")
	req.Header.Set("Git-Protocol", "version=2")
	req.SetPathValue("host", "example.test")
	req.SetPathValue("path", "org/repo/git-upload-pack")
	w := httptest.NewRecorder()
	f.uploadPack.ServeHTTP(w, req)
	return w
}

func assertAdvertisement(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Header().Get("Content-Type"), "application/x-git-upload-pack-advertisement")
}

func TestClientFallbackServesRecentRefsWhileUpstreamFails(t *testing.T) {
	fixture := newClientFallbackFixture(t, nil)
	setInfoRefsLsRemote(t, fixture.upstreamPath, false)
	assertAdvertisement(t, fixture.request(t))

	setInfoRefsLsRemote(t, "", true)
	assertAdvertisement(t, fixture.request(t))
	w := fixture.requestV2LsRefs(t)
	assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "refs/heads/main")

	assert.Equal(t, int32(0), fixture.transport.hits.Load())
}

func TestClientFallbackRejectsRefsStalerThanLimit(t *testing.T) {
	fixture := newClientFallbackFixture(t, func(c *git.RepositoryConfig) {
		c.MissingCommitTimeout = 2 * time.Second
	})
	setInfoRefsLsRemote(t, "", true)

	w := fixture.request(t)

	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.Equal(t, int32(0), fixture.transport.hits.Load())
}

func TestClientFallbackIgnoresBranchesOutsideFreshRefs(t *testing.T) {
	fixture := newClientFallbackFixture(t, nil)
	setInfoRefsLsRemote(t, fixture.upstreamPath, false)
	runInfoRefsGit(t, "-C", fixture.workPath, "push", "origin", "HEAD:refs/heads/feature")

	assertAdvertisement(t, fixture.request(t))
	assertAdvertisement(t, fixture.request(t))

	assert.Equal(t, int32(0), fixture.transport.hits.Load())
}

func TestClientFallbackFetchesMissingCommitOnceForConcurrentRequests(t *testing.T) {
	fixture := newClientFallbackFixture(t, nil)
	wantSHA := fixture.commitUpstream(t)
	fetches := setCountingGit(t, fixture.upstreamPath)

	var wg sync.WaitGroup
	codes := make([]int, 8)
	for i := range codes {
		wg.Go(func() { codes[i] = fixture.requestUploadPack(t, wantSHA).Code })
	}
	wg.Wait()

	for _, code := range codes {
		assert.Equal(t, http.StatusOK, code)
	}
	assert.Equal(t, 1, countLines(t, fetches))
	assert.Equal(t, int32(0), fixture.transport.hits.Load())
}

func TestClientFallbackFailsFastForCommitUpstreamLacks(t *testing.T) {
	fixture := newClientFallbackFixture(t, func(c *git.RepositoryConfig) {
		c.MissingCommitTimeout = 5 * time.Second
	})
	setInfoRefsLsRemote(t, fixture.upstreamPath, false)

	start := time.Now()
	w := fixture.requestUploadPack(t, strings.Repeat("a", 40))

	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.True(t, time.Since(start) < 5*time.Second)
	assert.Equal(t, int32(0), fixture.transport.hits.Load())
}

func TestClientFallbackRejectsPush(t *testing.T) {
	fixture := newClientFallbackFixture(t, nil)

	w := fixture.requestReceivePack(t)

	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.Equal(t, int32(0), fixture.transport.hits.Load())
}

func TestClientFallbackConfigValidation(t *testing.T) {
	tests := []struct {
		name string
		repo git.RepositoryConfig
	}{
		{"FreshRefsWithoutClientFallback", git.RepositoryConfig{FreshRefs: []string{"refs/heads/main"}}},
		{"ClientFallbackWithoutFreshRefs", git.RepositoryConfig{ClientFallback: true}},
		{"FreshRefsOutsideRefs", git.RepositoryConfig{ClientFallback: true, FreshRefs: []string{"main"}}},
		{"FreshRefsGlob", git.RepositoryConfig{ClientFallback: true, FreshRefs: []string{"refs/heads/*"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.repo.Name = "example.test/org/repo"
			ctx := logging.ContextWithLogger(t.Context(), slog.New(slog.DiscardHandler))
			manager := gitclone.NewManagerProvider(ctx, gitclone.Config{MirrorRoot: t.TempDir()}, nil)
			_, err := git.New(ctx, git.Config{Repositories: []git.RepositoryConfig{tt.repo}}, newTestScheduler(ctx, t),
				nil, newTestMux(), manager, func() (*githubapp.TokenManager, error) { return nil, nil }, //nolint:nilnil
				newTestSpools(t))
			assert.Error(t, err)
		})
	}
}
