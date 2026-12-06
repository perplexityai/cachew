package cache_test

import (
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alecthomas/assert/v2"
	"github.com/alecthomas/errors"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	"github.com/block/cachew/internal/cache"
	"github.com/block/cachew/internal/logging"
	"github.com/block/cachew/internal/s3client/s3clienttest"
)

// committedCompleteFails forwards the first CompleteMultipartUpload to the
// server and then reports a 500, as S3 does when it commits an upload but
// fails the response. minio-go retries, and the retry finds the upload gone.
type committedCompleteFails struct {
	next http.RoundTripper
	// afterCommit runs once the first Complete has committed on the server.
	afterCommit func() error
	// afterVerifyStat runs once the writer's post-retry Stat has its response.
	afterVerifyStat func()

	mu             sync.Mutex
	completes      int
	committedETag  string
	retryErrorCode string
	afterCommitErr error
	verifyStats    int
}

func (c *committedCompleteFails) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodHead {
		return c.roundTripStat(req)
	}
	if req.Method != http.MethodPost || !req.URL.Query().Has("uploadId") {
		return c.next.RoundTrip(req)
	}
	c.mu.Lock()
	c.completes++
	first := c.completes == 1
	c.mu.Unlock()
	resp, err := c.next.RoundTrip(req)
	if err != nil {
		return resp, err
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	if !first {
		var s3Err struct{ Code string }
		_ = xml.Unmarshal(body, &s3Err) //nolint:errcheck // a success body leaves Code empty
		c.mu.Lock()
		c.retryErrorCode = s3Err.Code
		c.mu.Unlock()
		resp.Body = io.NopCloser(bytes.NewReader(body))
		return resp, nil
	}
	// S3 can return 200 with an embedded Error, so only a result with an ETag
	// proves the commit.
	var result struct {
		XMLName xml.Name `xml:"CompleteMultipartUploadResult"`
		ETag    string
	}
	// A body that is not a commit result passes through to minio-go unchanged.
	if committed := xml.Unmarshal(body, &result) == nil && result.ETag != ""; !committed {
		resp.Body = io.NopCloser(bytes.NewReader(body))
		return resp, nil
	}
	c.mu.Lock()
	c.committedETag = result.ETag
	c.mu.Unlock()
	if c.afterCommit != nil {
		if err := c.afterCommit(); err != nil {
			c.mu.Lock()
			c.afterCommitErr = err
			c.mu.Unlock()
		}
	}
	injected := `<?xml version="1.0" encoding="UTF-8"?><Error><Code>InternalError</Code><Message>injected</Message></Error>`
	return &http.Response{
		StatusCode: http.StatusInternalServerError,
		Status:     "500 Internal Server Error",
		Proto:      resp.Proto, ProtoMajor: resp.ProtoMajor, ProtoMinor: resp.ProtoMinor,
		Header:  http.Header{"Content-Type": {"application/xml"}},
		Body:    io.NopCloser(strings.NewReader(injected)),
		Request: req,
	}, nil
}

func (c *committedCompleteFails) roundTripStat(req *http.Request) (*http.Response, error) {
	c.mu.Lock()
	verify := c.completes >= 2 && c.verifyStats == 0
	if verify {
		c.verifyStats++
	}
	c.mu.Unlock()
	resp, err := c.next.RoundTrip(req)
	if verify && err == nil && c.afterVerifyStat != nil {
		c.afterVerifyStat()
	}
	return resp, err
}

func (c *committedCompleteFails) observed() (completes int, committedETag, retryErrorCode string, afterCommitErr error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.completes, c.committedETag, c.retryErrorCode, c.afterCommitErr
}

func newBaseTransport(t *testing.T) *http.Transport {
	t.Helper()
	base, err := minio.DefaultTransport(false)
	assert.NoError(t, err)
	t.Cleanup(base.CloseIdleConnections)
	return base
}

func newS3CacheWithTransport(t *testing.T, bucket string, transport http.RoundTripper) (cache.Cache, context.Context) {
	t.Helper()
	_, ctx := logging.Configure(t.Context(), logging.Config{Level: slog.LevelError})
	client, err := minio.New(s3clienttest.Addr, &minio.Options{
		Creds:           credentials.NewStaticV4(s3clienttest.Username, s3clienttest.Password, ""),
		Transport:       transport,
		TrailingHeaders: true,
	})
	assert.NoError(t, err)
	c, err := cache.NewS3(ctx, cache.S3Config{
		Bucket:            bucket,
		MaxTTL:            time.Hour,
		UploadConcurrency: 4,
		UploadPartSizeMB:  16,
	}, func() (*minio.Client, error) { return client, nil })
	assert.NoError(t, err)
	return c, ctx
}

func writeEntry(ctx context.Context, tier cache.Cache, key cache.Key, body []byte) error {
	w, err := tier.Create(ctx, key, nil, time.Hour)
	if err != nil {
		return errors.WithStack(err)
	}
	if _, err := w.Write(body); err != nil {
		return errors.Join(err, w.Close())
	}
	return errors.WithStack(w.Close())
}

func readEntry(ctx context.Context, t *testing.T, tier cache.Cache, key cache.Key) []byte {
	t.Helper()
	r, _, err := tier.Open(ctx, key)
	assert.NoError(t, err)
	defer r.Close()
	got, err := io.ReadAll(r)
	assert.NoError(t, err)
	return got
}

func TestS3AdoptsCommittedRetriedComplete(t *testing.T) {
	bucket := s3clienttest.Start(t)
	transport := &committedCompleteFails{next: newBaseTransport(t)}
	tier, ctx := newS3CacheWithTransport(t, bucket, transport)
	defer tier.Close()

	key := cache.NewKey("complete-retried-after-commit")
	body := []byte("committed on the first attempt")
	assert.NoError(t, writeEntry(ctx, tier, key, body))

	completes, committedETag, retryErrorCode, _ := transport.observed()
	assert.True(t, completes >= 2, "Complete was not retried")
	assert.NotZero(t, committedETag, "first Complete did not commit")
	assert.Equal(t, minio.NoSuchUpload, retryErrorCode)
	assert.Equal(t, body, readEntry(ctx, t, tier, key))
}

func TestS3RejectsForeignRetriedComplete(t *testing.T) {
	bucket := s3clienttest.Start(t)
	key := cache.NewKey("complete-retried-after-foreign-commit")
	foreign := []byte("interleaved writer's object")
	base := newBaseTransport(t)
	direct, _ := newS3CacheWithTransport(t, bucket, base)
	defer direct.Close()
	transport := &committedCompleteFails{next: base}
	tier, ctx := newS3CacheWithTransport(t, bucket, transport)
	defer tier.Close()
	transport.afterCommit = func() error { return writeEntry(ctx, direct, key, foreign) }

	err := writeEntry(ctx, tier, key, []byte("overwritten before the retry"))
	resp, ok := errors.AsType[minio.ErrorResponse](err)
	assert.True(t, ok, "want an S3 error, got %v", err)
	assert.Equal(t, minio.NoSuchUpload, resp.Code)

	_, committedETag, _, afterCommitErr := transport.observed()
	assert.NotZero(t, committedETag, "first Complete did not commit")
	assert.NoError(t, afterCommitErr)
	assert.Equal(t, foreign, readEntry(ctx, t, tier, key))
}

func TestS3RemovesUploadCommittedBeforeCancel(t *testing.T) {
	bucket := s3clienttest.Start(t)
	transport := &committedCompleteFails{next: newBaseTransport(t)}
	tier, ctx := newS3CacheWithTransport(t, bucket, transport)
	defer tier.Close()
	writeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	transport.afterCommit = func() error { cancel(); return nil }

	key := cache.NewKey("complete-committed-then-cancelled")
	assert.IsError(t, writeEntry(writeCtx, tier, key, []byte("committed, then cancelled")), context.Canceled)

	_, committedETag, _, _ := transport.observed()
	assert.NotZero(t, committedETag, "first Complete did not commit")
	assertNoObject(ctx, t, bucket, key)
}

func TestS3RemovesUploadCancelledDuringVerify(t *testing.T) {
	bucket := s3clienttest.Start(t)
	transport := &committedCompleteFails{next: newBaseTransport(t)}
	tier, ctx := newS3CacheWithTransport(t, bucket, transport)
	defer tier.Close()
	writeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	transport.afterVerifyStat = cancel

	key := cache.NewKey("complete-cancelled-during-verify")
	assert.IsError(t, writeEntry(writeCtx, tier, key, []byte("verified, then cancelled")), context.Canceled)

	completes, committedETag, retryErrorCode, _ := transport.observed()
	assert.True(t, completes >= 2, "Complete was not retried")
	assert.NotZero(t, committedETag, "first Complete did not commit")
	assert.Equal(t, minio.NoSuchUpload, retryErrorCode)
	assertNoObject(ctx, t, bucket, key)
}

func assertNoObject(ctx context.Context, t *testing.T, bucket string, key cache.Key) {
	t.Helper()
	object := key.String()[:2] + "/" + key.String()
	_, err := s3clienttest.Client(t).StatObject(ctx, bucket, object, minio.StatObjectOptions{})
	resp, ok := errors.AsType[minio.ErrorResponse](err)
	assert.True(t, ok, "want NoSuchKey, got %v", err)
	assert.Equal(t, "NoSuchKey", resp.Code)
}
