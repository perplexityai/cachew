package strategy

import (
	"io"
	"maps"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/alecthomas/errors"

	"github.com/block/cachew/internal/cache"
	"github.com/block/cachew/internal/httputil"
)

type codeArtifactCacheMode string

const (
	codeArtifactCacheLookup            codeArtifactCacheMode = "lookup"
	codeArtifactCachePassthrough       codeArtifactCacheMode = "passthrough"
	codeArtifactFallbackLifetimeHeader                       = "X-Cachew-Codeartifact-Fallback-Lifetime"
	codeArtifactOriginValidatorsHeader                       = "X-Cachew-Codeartifact-Origin-Validators"
)

func (c *CodeArtifact) classifyRequest(r *http.Request) codeArtifactCacheMode {
	if len(r.Header.Values("Cache-Control")) != 0 || len(r.Header.Values("Pragma")) != 0 {
		return codeArtifactCachePassthrough
	}
	if r.Method != http.MethodGet || (r.Header.Get("Range") != "" && c.assets == nil) || r.URL.RawQuery != "" {
		return codeArtifactCachePassthrough
	}
	if strings.Contains(strings.ToLower(r.URL.EscapedPath()), "%2f") {
		return codeArtifactCachePassthrough
	}
	return codeArtifactCacheLookup
}

func (c *CodeArtifact) cacheKey(r *http.Request) cache.Key {
	origin := c.originURL(r)
	var key strings.Builder
	if c.assets != nil {
		key.WriteString(c.assets.client.Options().Region + "/" + c.assets.owner + "/" + c.assets.domain + "\n")
	}
	key.WriteString(origin.String())
	for _, name := range []string{headerAccept, headerAcceptEncoding} {
		if values := r.Header.Values(name); len(values) > 0 {
			key.WriteByte('\n')
			key.WriteString(name)
			key.WriteByte('=')
			key.WriteString(strings.Join(values, ","))
		}
	}
	return cache.NewKey(key.String())
}

func (c *CodeArtifact) serveCached(w http.ResponseWriter, r *http.Request) bool {
	var body io.ReadCloser
	var headers http.Header
	tier := cache.BackendType(codeArtifactCacheTierUnknown)
	var err error
	ranged := c.assets != nil && r.Header.Get("Range") != ""
	if ranged {
		// Evaluate freshness and HTTP preconditions against full-object metadata
		// before a range read changes Content-Length or returns 416.
		headers, err = c.cache.Stat(r.Context(), c.cacheKey(r))
	} else {
		body, headers, tier, err = cache.OpenWithTier(r.Context(), c.cache, c.cacheKey(r))
	}
	if err == nil && headers.Get(codeArtifactFallbackLifetimeHeader) != "" {
		updateCodeArtifactAge(headers, time.Now())
		policy := map[string]string{"max-age": strconv.FormatInt(int64(c.immutableFallbackTTL/time.Second), 10)}
		if _, fresh := codeArtifactFreshnessLifetime(headers, policy, time.Now()); !fresh {
			if body != nil {
				_ = body.Close()
			}
			return false
		}
	}
	storedETag := headers.Get("ETag")
	if err == nil {
		headers = codeArtifactOriginHeaders(headers, time.Now())
		if status := cachedPreconditionStatus(r, headers); status != 0 {
			c.metric.recordCache(r.Context(), codeArtifactCacheHit, boundedCodeArtifactCacheTier(tier))
			if body != nil {
				if closeErr := body.Close(); closeErr != nil {
					c.logger.ErrorContext(r.Context(), "Failed to close cached CodeArtifact response", "error", closeErr)
				}
			}
			if status == http.StatusNotModified {
				copyHeaders(w.Header(), headers)
			}
			w.WriteHeader(status)
			return true
		}
	}
	if err == nil && ranged {
		opts := cache.RequestOptions{Range: r.Header.Get("Range"), IfRange: r.Header.Get("If-Range"), IfMatch: storedETag}
		if opts.IfRangeMisses(headers.Get("ETag")) {
			opts.Range = ""
		}
		body, headers, tier, err = cache.OpenWithTier(r.Context(), c.cache, c.cacheKey(r), func(o *cache.RequestOptions) { *o = opts })
		if errors.Is(err, cache.ErrPreconditionFailed) {
			// The entry changed after Stat; evaluate the request at the origin.
			return false
		}
		headers = codeArtifactOriginHeaders(headers, time.Now())
		if errors.Is(err, cache.ErrRangeNotSatisfiable) {
			headers.Set("Content-Length", "0")
		}
	}
	if handled, _, serveErr := httputil.ServeCacheHit(w, headers, body, err); handled {
		c.metric.recordCache(r.Context(), codeArtifactCacheHit, boundedCodeArtifactCacheTier(tier))
		if serveErr != nil {
			c.logger.ErrorContext(r.Context(), "Failed to serve cached CodeArtifact response", "error", serveErr)
		}
		return true
	}
	if errors.Is(err, os.ErrNotExist) {
		c.metric.recordCache(r.Context(), codeArtifactCacheMiss, codeArtifactCacheTierNone)
		return false
	}
	c.metric.recordCache(r.Context(), codeArtifactCacheReadFailure, codeArtifactCacheTierUnknown)
	c.logger.ErrorContext(r.Context(), "Failed to read CodeArtifact cache", "error", err)
	return false
}

func (c *CodeArtifact) serveCacheFill(w http.ResponseWriter, r *http.Request, mode codeArtifactCacheMode, epoch uint64) string {
	if r.Context().Err() != nil {
		return codeArtifactAuditCanceled
	}
	wait, finish, changed := c.claimCacheFill(c.cacheKey(r), epoch)
	if finish != nil {
		defer finish()
		if changed && c.serveCached(w, r) {
			return codeArtifactAuditCache
		}
		c.serveOrigin(w, r, mode)
		return codeArtifactAuditOrigin
	}
	select {
	case <-r.Context().Done():
		return codeArtifactAuditCanceled
	case <-wait:
	}
	if r.Context().Err() != nil {
		return codeArtifactAuditCanceled
	}
	if c.serveCached(w, r) {
		return codeArtifactAuditCache
	}
	// A failed fill must not turn its waiting requests into concurrent S3
	// retries, or serialize downloads behind repeated failures during an outage.
	c.serveOrigin(w, r, codeArtifactCachePassthrough)
	return codeArtifactAuditOrigin
}

func (c *CodeArtifact) claimCacheFill(key cache.Key, epoch uint64) (<-chan struct{}, func(), bool) {
	c.fillMu.Lock()
	defer c.fillMu.Unlock()
	if pending := c.fills[key]; pending != nil {
		return pending, nil, false
	}
	if c.fills == nil {
		c.fills = make(map[cache.Key]chan struct{})
	}
	done := make(chan struct{})
	c.fills[key] = done
	return nil, func() {
		c.fillMu.Lock()
		defer c.fillMu.Unlock()
		c.fillEpoch.Add(1)
		delete(c.fills, key)
		close(done)
	}, epoch != c.fillEpoch.Load()
}

func (c *CodeArtifact) streamAndCache(
	w http.ResponseWriter,
	r *http.Request,
	resp *http.Response,
	responseHeaders http.Header,
) {
	fallback := c.immutableFallbackTTL
	if shouldRewriteCodeArtifactMetadata(c.originURL(r).Path) {
		fallback = 0
	}
	cacheHeaders, ttl, createOptions, cacheable := codeArtifactCacheEntry(responseHeaders, time.Now(), fallback)
	if !cacheable {
		c.metric.recordCache(r.Context(), codeArtifactCacheNotCacheable, codeArtifactCacheTierNone)
		c.streamOriginBody(w, r, resp.Body)
		return
	}

	fillCtx, cancelFill := httputil.CacheFillContext(r.Context())
	defer cancelFill()
	key := c.cacheKey(r)
	writer, err := c.cache.Create(fillCtx, key, cacheHeaders, ttl, createOptions...)
	if err != nil {
		c.metric.recordCache(r.Context(), codeArtifactCacheWriteFailure, codeArtifactCacheTierAll)
		c.logger.ErrorContext(r.Context(), "Failed to create CodeArtifact cache entry", "cache_key", key.String(), "error", err)
		c.streamOriginBody(w, r, resp.Body)
		return
	}

	cacheCopy := &bestEffortCacheWriter{writer: writer}
	started := time.Now()
	reader := &codeArtifactStreamReader{reader: resp.Body}
	written, copyErr := io.Copy(w, io.TeeReader(reader, cacheCopy))
	if copyErr != nil || cacheCopy.err != nil {
		abortCause := cacheCopy.err
		if copyErr != nil {
			// Backends may return the cancellation cause from Abort. Keep raw
			// upstream errors out of the storage error log below.
			abortCause = errors.Join(errors.Errorf("CodeArtifact response stream failed: %s", codeArtifactBodyError(r.Context(), copyErr)), abortCause)
		}
		abortErr := writer.Abort(abortCause)
		c.metric.recordCache(r.Context(), codeArtifactCacheWriteFailure, codeArtifactCacheTierAll)
		if err := errors.Join(cacheCopy.err, abortErr); err != nil {
			c.logger.ErrorContext(r.Context(), "Failed to cache complete CodeArtifact response", "cache_key", key.String(), "error", err)
		}
		if copyErr != nil {
			c.abortStream(w, r, reader, streamBytesWritten(w, written), started, copyErr)
		}
		return
	}
	if err := writer.Close(); err != nil {
		c.metric.recordCache(r.Context(), codeArtifactCacheWriteFailure, codeArtifactCacheTierAll)
		c.logger.ErrorContext(r.Context(), "Failed to commit CodeArtifact cache entry", "cache_key", key.String(), "error", err)
		return
	}
	c.metric.recordCache(r.Context(), codeArtifactCacheStored, codeArtifactCacheTierAll)
}

func codeArtifactCacheEntry(headers http.Header, now time.Time, fallback time.Duration) (http.Header, time.Duration, []cache.Option, bool) {
	directives, ok := parseCodeArtifactCacheControl(headers.Values("Cache-Control"))
	if !ok || !codeArtifactSharedCachePolicyAllowsStorage(directives) || !supportedCodeArtifactVary(headers.Values("Vary")) {
		return nil, 0, nil, false
	}
	if headers.Get("Set-Cookie") != "" {
		return nil, 0, nil, false
	}
	_, hasMaxAge := directives["max-age"]
	_, hasSharedMaxAge := directives["s-maxage"]
	useFallback := !hasMaxAge && !hasSharedMaxAge && len(headers.Values("Expires")) == 0 && fallback > 0
	if useFallback {
		directives["max-age"] = strconv.FormatInt(int64(fallback/time.Second), 10)
	}
	ttl, ok := codeArtifactFreshnessLifetime(headers, directives, now)
	if !ok {
		return nil, 0, nil, false
	}
	cacheHeaders := maps.Clone(headers)
	cacheHeaders.Del(codeArtifactFallbackLifetimeHeader)
	if useFallback {
		cacheHeaders.Set(codeArtifactFallbackLifetimeHeader, directives["max-age"])
	}
	cacheHeaders.Set(cache.ExpirationKey, now.Add(ttl).UTC().Format(time.RFC3339Nano))
	validators := make([]string, 0, 2)
	var createOptions []cache.Option
	etag := cacheHeaders.Get(cache.ETagKey)
	if etag != "" {
		rawETag, err := cache.RawETagFromHeader(etag)
		if err != nil {
			return nil, 0, nil, false
		}
		validators = append(validators, "etag")
		createOptions = []cache.Option{cache.WithETag(rawETag)}
	}
	if cacheHeaders.Get("Last-Modified") != "" {
		validators = append(validators, "last-modified")
	}
	cacheHeaders.Set(codeArtifactOriginValidatorsHeader, strings.Join(validators, ","))
	return cacheHeaders, ttl, createOptions, true
}

func sanitizeCodeArtifactETag(headers http.Header) {
	etag := headers.Get(cache.ETagKey)
	if etag == "" {
		return
	}
	if _, err := cache.RawETagFromHeader(etag); err == nil {
		return
	}
	if weakETag, ok := strings.CutPrefix(etag, "W/"); ok {
		if _, err := cache.RawETagFromHeader(weakETag); err == nil {
			return
		}
	}
	headers.Del(cache.ETagKey)
}

func parseCodeArtifactCacheControl(values []string) (map[string]string, bool) {
	directives := make(map[string]string)
	for _, value := range values {
		for directive := range strings.SplitSeq(value, ",") {
			name, argument, hasArgument := strings.Cut(strings.TrimSpace(directive), "=")
			name = strings.ToLower(strings.TrimSpace(name))
			if name == "" {
				continue
			}
			if _, duplicate := directives[name]; duplicate {
				return nil, false
			}
			if hasArgument {
				argument = strings.TrimSpace(argument)
				if strings.HasPrefix(argument, `"`) {
					unquoted, err := strconv.Unquote(argument)
					if err != nil {
						return nil, false
					}
					argument = unquoted
				}
			}
			directives[name] = argument
		}
	}
	return directives, true
}

func codeArtifactSharedCachePolicyAllowsStorage(directives map[string]string) bool {
	for _, required := range []string{"public", "immutable"} {
		if argument, ok := directives[required]; !ok || argument != "" {
			return false
		}
	}
	for _, forbidden := range []string{"no-cache", "no-store", "private"} {
		if _, ok := directives[forbidden]; ok {
			return false
		}
	}
	return true
}

func supportedCodeArtifactVary(values []string) bool {
	for _, value := range values {
		for field := range strings.SplitSeq(value, ",") {
			switch strings.ToLower(strings.TrimSpace(field)) {
			case "", "accept", "accept-encoding":
			case "*":
				return false
			default:
				return false
			}
		}
	}
	return true
}

func codeArtifactFreshnessLifetime(headers http.Header, directives map[string]string, now time.Time) (time.Duration, bool) {
	value, ok := directives["s-maxage"]
	if !ok {
		value, ok = directives["max-age"]
	}
	if !ok {
		return 0, false
	}
	seconds, err := strconv.ParseInt(value, 10, 64)
	if err != nil || seconds <= 0 || seconds > int64(time.Duration(1<<63-1)/time.Second) {
		return 0, false
	}

	age := time.Duration(0)
	if ageValue := headers.Get("Age"); ageValue != "" {
		ageSeconds, err := strconv.ParseInt(ageValue, 10, 64)
		if err != nil || ageSeconds < 0 || ageSeconds > int64(time.Duration(1<<63-1)/time.Second) {
			return 0, false
		}
		age = time.Duration(ageSeconds) * time.Second
	}
	if date, err := http.ParseTime(headers.Get("Date")); err == nil && now.After(date) {
		age = max(age, now.Sub(date))
	}
	ttl := time.Duration(seconds)*time.Second - age
	return ttl, ttl > 0
}

func codeArtifactOriginHeaders(headers http.Header, now time.Time) http.Header {
	originHeaders := maps.Clone(headers)
	updateCodeArtifactAge(originHeaders, now)
	originHeaders.Del(cache.ExpirationKey)
	originHeaders.Del(codeArtifactFallbackLifetimeHeader)
	validators := originHeaders.Get(codeArtifactOriginValidatorsHeader)
	originHeaders.Del(codeArtifactOriginValidatorsHeader)
	if !commaSeparatedValueContains(validators, "etag") {
		originHeaders.Del(cache.ETagKey)
	}
	if !commaSeparatedValueContains(validators, "last-modified") {
		originHeaders.Del("Last-Modified")
	}
	return originHeaders
}

func updateCodeArtifactAge(headers http.Header, now time.Time) {
	expiresAt, err := time.Parse(time.RFC3339Nano, headers.Get(cache.ExpirationKey))
	if err != nil {
		return
	}
	directives, ok := parseCodeArtifactCacheControl(headers.Values("Cache-Control"))
	if !ok {
		return
	}
	value, ok := directives["s-maxage"]
	if !ok {
		value, ok = directives["max-age"]
	}
	if !ok {
		value = headers.Get(codeArtifactFallbackLifetimeHeader)
	}
	seconds, err := strconv.ParseInt(value, 10, 64)
	if err != nil || seconds < 0 || seconds > int64(time.Duration(1<<63-1)/time.Second) {
		return
	}
	age := time.Duration(seconds)*time.Second - expiresAt.Sub(now)
	age = max(age, 0)
	headers.Set("Age", strconv.FormatInt(int64(age/time.Second), 10))
}

func cachedPreconditionStatus(r *http.Request, headers http.Header) int {
	etag := headers.Get(cache.ETagKey)
	if ifMatch := r.Header.Get("If-Match"); ifMatch != "" {
		if !strongETagListMatches(ifMatch, etag) {
			return http.StatusPreconditionFailed
		}
	} else {
		if status := unmodifiedSinceStatus(r, headers); status != 0 {
			return status
		}
	}

	if ifNoneMatch := r.Header.Get("If-None-Match"); ifNoneMatch != "" {
		if weakETagListMatches(ifNoneMatch, etag) {
			return http.StatusNotModified
		}
		return 0
	}
	return modifiedSinceStatus(r, headers)
}

func unmodifiedSinceStatus(r *http.Request, headers http.Header) int {
	lastModified, err := http.ParseTime(headers.Get("Last-Modified"))
	if err != nil {
		return 0
	}
	unmodifiedSince, err := http.ParseTime(r.Header.Get("If-Unmodified-Since"))
	if err == nil && lastModified.After(unmodifiedSince) {
		return http.StatusPreconditionFailed
	}
	return 0
}

func modifiedSinceStatus(r *http.Request, headers http.Header) int {
	lastModified, err := http.ParseTime(headers.Get("Last-Modified"))
	if err != nil {
		return 0
	}
	modifiedSince, err := http.ParseTime(r.Header.Get("If-Modified-Since"))
	if err == nil && !lastModified.After(modifiedSince) {
		return http.StatusNotModified
	}
	return 0
}

func strongETagListMatches(headerValue, etag string) bool {
	for candidate := range strings.SplitSeq(headerValue, ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "*" || (etag != "" && !strings.HasPrefix(candidate, "W/") && candidate == etag) {
			return true
		}
	}
	return false
}

func weakETagListMatches(headerValue, etag string) bool {
	for candidate := range strings.SplitSeq(headerValue, ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "*" || (etag != "" && strings.TrimPrefix(candidate, "W/") == strings.TrimPrefix(etag, "W/")) {
			return true
		}
	}
	return false
}

func commaSeparatedValueContains(headerValue, want string) bool {
	for value := range strings.SplitSeq(headerValue, ",") {
		if strings.EqualFold(strings.TrimSpace(value), want) {
			return true
		}
	}
	return false
}

type bestEffortCacheWriter struct {
	writer cache.Writer
	err    error
}

func (w *bestEffortCacheWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return len(p), nil //nolint:nilerr // Cache failures must not interrupt the response stream.
	}
	written, err := w.writer.Write(p)
	if err != nil {
		w.err = err
		return len(p), nil //nolint:nilerr // Cache failures must not interrupt the response stream.
	}
	if written != len(p) {
		w.err = io.ErrShortWrite
	}
	return len(p), nil
}

var _ io.Writer = (*bestEffortCacheWriter)(nil)
