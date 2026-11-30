package git

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/cgi" //nolint:gosec // CVE-2016-5386 only affects Go < 1.6.3
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/alecthomas/errors"

	"github.com/block/cachew/internal/gitclone"
	"github.com/block/cachew/internal/httputil"
	"github.com/block/cachew/internal/logging"
)

// bufferedResponseWriter buffers the response up to a threshold before writing
// to the underlying writer. Once the threshold is exceeded, the buffer is flushed
// and subsequent writes go directly through. If the threshold is never exceeded,
// the caller must call commit() explicitly, or the response is discarded (allowing
// a clean fallback to a different handler).
type bufferedResponseWriter struct {
	w         http.ResponseWriter
	headers   http.Header
	buf       bytes.Buffer
	code      int
	committed bool
	threshold int
}

func newBufferedResponseWriter(w http.ResponseWriter, threshold int) *bufferedResponseWriter {
	return &bufferedResponseWriter{
		w:         w,
		headers:   make(http.Header),
		code:      http.StatusOK,
		threshold: threshold,
	}
}

func (b *bufferedResponseWriter) Header() http.Header {
	if b.committed {
		return b.w.Header()
	}
	return b.headers
}

func (b *bufferedResponseWriter) WriteHeader(code int) {
	if !b.committed {
		b.code = code
	}
}

func (b *bufferedResponseWriter) Write(p []byte) (int, error) {
	if b.committed {
		return b.w.Write(p) //nolint:wrapcheck
	}
	if b.buf.Len()+len(p) >= b.threshold {
		b.commit()
		return b.w.Write(p) //nolint:wrapcheck
	}
	n, _ := b.buf.Write(p) // bytes.Buffer.Write never returns an error
	return n, nil
}

// commit flushes the buffered response to the underlying writer.
func (b *bufferedResponseWriter) commit() {
	if b.committed {
		return
	}
	b.committed = true
	for k, vs := range b.headers {
		for _, v := range vs {
			b.w.Header().Add(k, v)
		}
	}
	b.w.WriteHeader(b.code)
	_, _ = io.Copy(b.w, &b.buf) //nolint:errcheck
}

// serveFromBackend serves the request using git http-backend against the local
// mirror. It returns true if the request should be retried against upstream —
// specifically when git upload-pack rejects the request with "not our ref",
// indicating the local mirror is missing an object the client wants (typically
// due to a concurrent force-push fetch orphaning a previously-advertised commit).
func (s *Strategy) serveFromBackend(w http.ResponseWriter, r *http.Request, repo *gitclone.Repository) bool {
	ctx := r.Context()
	logger := logging.FromContext(ctx)

	gitPath, err := exec.LookPath("git")
	if err != nil {
		httputil.ErrorResponse(w, r, http.StatusInternalServerError, "git not found in PATH")
		return false
	}

	absRoot, err := filepath.Abs(s.cloneManager.Config().MirrorRoot)
	if err != nil {
		httputil.ErrorResponse(w, r, http.StatusInternalServerError, "failed to get absolute path")
		return false
	}

	host := r.PathValue("host")
	pathValue := r.PathValue("path")

	var gitOperation string
	var repoPathWithSuffix string

	for _, op := range []string{"/info/refs", "/git-upload-pack", "/git-receive-pack"} {
		if idx := strings.Index(pathValue, op); idx != -1 {
			repoPathWithSuffix = pathValue[:idx]
			gitOperation = pathValue[idx:]
			break
		}
	}

	repoPath := strings.TrimSuffix(repoPathWithSuffix, ".git")
	backendPath := "/" + host + "/" + repoPath + gitOperation

	logger.DebugContext(r.Context(), "Serving with git http-backend", "original_path", r.URL.Path,
		"backend_path", backendPath, "clone_path", repo.Path())

	// No read lock needed: git http-backend (upload-pack) handles concurrent
	// access safely via git's own file-level locking. Holding a read lock here
	// blocks fetches for the entire duration of a clone stream (minutes for
	// large repos), which combined with RWMutex writer-priority semantics
	// causes all subsequent requests to hang.

	// Buffer up to 1 MB before committing to the client. "not our ref" errors
	// are always tiny (<1 KB), so if the response stays small we can detect and
	// suppress the error before any bytes reach the client, allowing a clean
	// fallback to upstream. Large successful pack responses exceed the threshold
	// and are streamed through normally.
	const fallbackThreshold = 1 << 20 // 1 MB
	bw := newBufferedResponseWriter(w, fallbackThreshold)

	var stderrBuf bytes.Buffer

	// Host Git configuration is unrelated to serving mirrors and can add command-backed upload-pack behavior.
	handler := &cgi.Handler{
		Path:   gitPath,
		Args:   []string{"http-backend"},
		Stderr: &stderrBuf,
		Env: []string{
			"GIT_PROJECT_ROOT=" + absRoot,
			"GIT_HTTP_EXPORT_ALL=1",
			"GIT_HTTP_MAX_REQUEST_BUFFER=100M",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=" + os.DevNull,
			"PATH=" + os.Getenv("PATH"),
		},
	}

	r2 := r.Clone(r.Context())
	r2.URL.Path = backendPath

	// Go's cgi.Handler rejects chunked request bodies with a 400.
	// Buffer the body so we can set ContentLength and clear TransferEncoding.
	if r2.ContentLength < 0 {
		body, err := io.ReadAll(r2.Body)
		if err != nil {
			httputil.ErrorResponse(w, r, http.StatusInternalServerError, "failed to read request body")
			return false
		}
		r2.Body = io.NopCloser(bytes.NewReader(body))
		r2.ContentLength = int64(len(body))
		r2.TransferEncoding = nil
	}

	handler.ServeHTTP(bw, r2)

	if stderrBuf.Len() > 0 {
		stderr := stderrBuf.String()
		logger.ErrorContext(r.Context(), "git http-backend error", "stderr", stderr, "path", backendPath)
		if !bw.committed && strings.Contains(stderr, "not our ref") {
			return true
		}
	}

	bw.commit()
	return false
}

// checkRefsStale checks whether the local mirror's refs are behind upstream.
// Returns true if a fetch is needed. The caller decides whether to fetch
// synchronously or fall back to upstream.
func (s *Strategy) checkRefsStale(ctx context.Context, repo *gitclone.Repository) (bool, error) {
	needsFetch, err := repo.EnsureRefsUpToDate(ctx)
	if err != nil {
		return false, errors.Wrap(err, "check upstream refs")
	}
	return needsFetch, nil
}

// Outcomes recorded by cachew.git.client_fallback_requests_total.
const (
	clientFallbackServed           = "served"
	clientFallbackServedAfterFetch = "served_after_fetch"
	clientFallbackMissingCommit    = "missing_commit"
	clientFallbackStale            = "stale"
	clientFallbackNotReady         = "not_ready"
	clientFallbackWriteDenied      = "write_denied"
	clientFallbackUnsupported      = "unsupported"
)

var errWaitTimedOut = errors.New("timed out waiting for mirror refresh")

// clientFallback holds the per-strategy state for client-fallback repositories.
// Refreshes and missing-object fetches run detached from requests, so a
// cancelled or timed-out client never aborts work other clients are waiting on.
type clientFallback struct {
	refreshes      *coalescer
	missingFetches *coalescer
	refCheckJobs   sync.Map // One entry per upstream URL prevents duplicate periodic jobs.
}

func newClientFallback() *clientFallback {
	return &clientFallback{
		refreshes:      &coalescer{},
		missingFetches: &coalescer{},
	}
}

// coalescer runs at most one call per key at a time. Callers that arrive while
// a call runs share its result instead of starting another.
type coalescer struct {
	mu    sync.Mutex
	calls map[string]*coalescedCall
}

type coalescedCall struct {
	done chan struct{}
	err  error
}

func (c *coalescer) do(key string, fn func() error) *coalescedCall {
	c.mu.Lock()
	defer c.mu.Unlock()
	if call, ok := c.calls[key]; ok {
		return call
	}
	if c.calls == nil {
		c.calls = make(map[string]*coalescedCall)
	}
	call := &coalescedCall{done: make(chan struct{})}
	c.calls[key] = call
	go func() {
		call.err = fn()
		c.mu.Lock()
		delete(c.calls, key)
		c.mu.Unlock()
		close(call.done)
	}()
	return call
}

// clientFallbackConfig returns the repository configuration when the request's
// repository is configured for client fallback.
func (s *Strategy) clientFallbackConfig(host, pathValue string) (RepositoryConfig, bool) {
	cfg := s.repositoryFor("https://" + host + "/" + ExtractRepoPath(pathValue))
	return cfg, cfg.ClientFallback
}

func repositoryName(host, pathValue string) string {
	return host + "/" + ExtractRepoPath(pathValue)
}

// rejectClientFallback answers a request that a client-fallback repository
// never proxies. 503 makes Git clients, and the Buildkite agent's remote mirror
// probe, give up on the mirror and use the origin.
func (s *Strategy) rejectClientFallback(w http.ResponseWriter, r *http.Request, repo, outcome string, status int, msg string) {
	s.metrics.recordClientFallback(r.Context(), outcome, repo)
	httputil.ErrorResponse(w, r, status, msg)
}

// refreshMirror starts, or joins, one scoped ref check and, if the mirror is
// behind, one fetch.
func (s *Strategy) refreshMirror(repo *gitclone.Repository, cfg RepositoryConfig) *coalescedCall {
	return s.fallback.refreshes.do(repo.UpstreamURL(), func() error {
		ctx := s.ctx
		start := time.Now()
		behind, err := repo.BehindUpstream(ctx, cfg.FreshRefs)
		if err != nil {
			s.metrics.recordOperation(ctx, "ref_check", "error", time.Since(start))
			return errors.Wrap(err, "check fresh refs")
		}
		s.metrics.recordOperation(ctx, "ref_check", "success", time.Since(start))
		if !behind {
			return nil
		}
		return s.doFetch(ctx, repo)
	})
}

// fetchMissingObject starts, or joins, one fetch for objects the mirror lacks.
// A fetch that finished within ref-check-interval already reflects upstream, so
// repeated requests for an object upstream does not have fail without another fetch.
func (s *Strategy) fetchMissingObject(repo *gitclone.Repository) *coalescedCall {
	return s.fallback.missingFetches.do(repo.UpstreamURL(), func() error {
		if !repo.NeedsFetch(s.cloneManager.Config().RefCheckInterval) {
			return nil
		}
		return s.doFetch(s.ctx, repo)
	})
}

func waitForRefresh(ctx context.Context, call *coalescedCall, timeout time.Duration) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-call.done:
		return call.err
	case <-timer.C:
		return errWaitTimedOut
	case <-ctx.Done():
		return errors.WithStack(ctx.Err())
	}
}

func isProtocolV2(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Git-Protocol"), "version=2")
}

// serveClientFallback serves a ready mirror without ever contacting upstream on
// the request path. Ref advertisements are served while the mirror matched
// upstream within max-staleness; objects are served whenever present, since a
// commit ID names the same content however old the mirror is.
func (s *Strategy) serveClientFallback(w http.ResponseWriter, r *http.Request, repo *gitclone.Repository,
	cfg RepositoryConfig, host, pathValue string, isInfoRefs bool,
) error {
	ctx := r.Context()
	logger := logging.FromContext(ctx)
	repoName := repositoryName(host, pathValue)

	// A protocol v2 info/refs response only advertises capabilities; the refs
	// come from a later ls-refs command.
	isDiscovery := isInfoRefs && !isProtocolV2(r)
	if !isInfoRefs {
		var err error
		if isDiscovery, err = requestIsLsRefs(pathValue, r); err != nil {
			return errors.Wrap(err, "inspect ls-refs request")
		}
	}

	if isDiscovery {
		age := time.Since(repo.LastSync())
		s.metrics.recordMirrorStaleness(ctx, repoName, age)
		if age >= s.cloneManager.Config().RefCheckInterval {
			refresh := s.refreshMirror(repo, cfg)
			if age >= cfg.MaxStaleness {
				// After a restart LastSync is unset and the first check is
				// usually quick, so wait briefly rather than fail at once.
				if err := waitForRefresh(ctx, refresh, cfg.MissingCommitTimeout); err != nil {
					logger.WarnContext(ctx, "Mirror refresh failed for stale client-fallback repository", "upstream",
						repo.UpstreamURL(), "error", err)
				}
				if time.Since(repo.LastSync()) >= cfg.MaxStaleness {
					s.rejectClientFallback(w, r, repoName, clientFallbackStale, http.StatusServiceUnavailable,
						"mirror refs are stale; use the origin")
					return nil
				}
			}
		}
	}

	var body []byte
	if r.Body != nil && r.Body != http.NoBody {
		var err error
		if body, err = io.ReadAll(r.Body); err != nil {
			return errors.Wrap(err, "read request body")
		}
	}
	replayBody := func() {
		if body != nil {
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
			r.TransferEncoding = nil
		}
	}

	replayBody()
	if !s.serveFromBackend(w, r, repo) {
		s.metrics.recordClientFallback(ctx, clientFallbackServed, repoName)
		return nil
	}

	if err := waitForRefresh(ctx, s.fetchMissingObject(repo), cfg.MissingCommitTimeout); err != nil {
		logger.WarnContext(ctx, "Fetch for missing object failed", "upstream", repo.UpstreamURL(), "error", err)
	} else {
		replayBody()
		if !s.serveFromBackend(w, r, repo) {
			s.metrics.recordClientFallback(ctx, clientFallbackServedAfterFetch, repoName)
			return nil
		}
	}
	s.rejectClientFallback(w, r, repoName, clientFallbackMissingCommit, http.StatusServiceUnavailable,
		"object not in mirror; use the origin")
	return nil
}

// scheduleRefCheckJob keeps a client-fallback mirror within ref-check-interval
// of upstream even when no client asks for refs.
func (s *Strategy) scheduleRefCheckJob(repo *gitclone.Repository, cfg RepositoryConfig) {
	upstream := repo.UpstreamURL()
	if _, loaded := s.fallback.refCheckJobs.LoadOrStore(upstream, true); loaded {
		return
	}
	interval := s.cloneManager.Config().RefCheckInterval
	s.scheduler.SubmitPeriodicJob(upstream+"/ref-check", "ref-check-periodic", interval, func(ctx context.Context) error {
		call := s.refreshMirror(repo, cfg)
		select {
		case <-call.done:
			return call.err
		case <-ctx.Done():
			return errors.WithStack(ctx.Err())
		}
	})
}
