package cache_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/alecthomas/assert/v2"
	"github.com/alecthomas/errors"
	"github.com/minio/minio-go/v7"

	"github.com/block/cachew/internal/cache"
	"github.com/block/cachew/internal/logging"
	"github.com/block/cachew/internal/s3client"
	"github.com/block/cachew/internal/s3client/s3clienttest"
)

const multipartPartSize = 16 << 20

// newMultipartS3Cache uploads in concurrent 16 MiB parts, the shape a mirror
// seed upload has, regardless of the host's CPU count.
func newMultipartS3Cache(ctx context.Context, t *testing.T, bucket string) cache.Cache {
	t.Helper()
	c, err := cache.NewS3(ctx, cache.S3Config{
		Bucket:            bucket,
		MaxTTL:            time.Hour,
		UploadConcurrency: 4,
		UploadPartSizeMB:  multipartPartSize >> 20,
	}, s3client.NewClientProvider(ctx, s3client.Config{Endpoint: s3clienttest.Addr}))
	assert.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, c.Close()) })
	return c
}

func writeParts(t *testing.T, w io.Writer, parts int) []byte {
	t.Helper()
	data := make([]byte, parts*multipartPartSize)
	_, err := rand.Read(data)
	assert.NoError(t, err)
	_, err = w.Write(data)
	assert.NoError(t, err)
	return data
}

// incompleteUploads lists the object's in-progress multipart uploads with
// their uploaded part counts.
func incompleteUploads(ctx context.Context, t *testing.T, bucket, object string) map[string]int {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	client := s3clienttest.Client(t)
	core := minio.Core{Client: client}
	uploads := map[string]int{}
	for upload := range client.ListIncompleteUploads(ctx, bucket, object, true) {
		assert.NoError(t, upload.Err)
		parts, err := core.ListObjectParts(ctx, bucket, upload.Key, upload.UploadID, 0, 1000)
		assert.NoError(t, err)
		uploads[upload.UploadID] = len(parts.ObjectParts)
	}
	return uploads
}

func TestS3AbortedWriteLeavesNoMultipartUpload(t *testing.T) {
	bucket := s3clienttest.Start(t)
	_, ctx := logging.Configure(t.Context(), logging.Config{Level: slog.LevelError})
	tier := newMultipartS3Cache(ctx, t, bucket)

	key := cache.NewKey("aborted-multipart")
	// Scoped to the object because MinIO lists other buckets' uploads for an
	// empty prefix.
	object := key.String()[:2] + "/" + key.String()
	// MinIO keeps uploads leaked by earlier runs; only this write's count.
	earlier := incompleteUploads(ctx, t, bucket, object)
	w, err := tier.Create(ctx, key, nil, time.Hour)
	assert.NoError(t, err)
	// Releases the upload if an assertion stops the test before it finishes.
	t.Cleanup(func() { _ = w.Abort(errors.New("test cleanup")) })
	writeParts(t, w, 4)
	// Wait until parts are on the server so the abort hits a live multipart
	// upload, as a long mirror-seed upload does.
	assert.True(t, waitForCondition(t, func() bool {
		for id, parts := range incompleteUploads(ctx, t, bucket, object) {
			if _, ok := earlier[id]; !ok && parts >= 2 {
				return true
			}
		}
		return false
	}))
	assert.Error(t, w.Abort(errors.New("disk tier full")))

	var leaked []string
	for id := range incompleteUploads(ctx, t, bucket, object) {
		if _, ok := earlier[id]; !ok {
			leaked = append(leaked, id)
		}
	}
	assert.Zero(t, leaked)
}

func TestS3MultipartWriteRoundTrips(t *testing.T) {
	bucket := s3clienttest.Start(t)
	_, ctx := logging.Configure(t.Context(), logging.Config{Level: slog.LevelError})
	tier := newMultipartS3Cache(ctx, t, bucket)

	key := cache.NewKey("multipart")
	w, err := tier.Create(ctx, key, nil, time.Hour)
	assert.NoError(t, err)
	// Releases the upload if an assertion stops the test before it finishes.
	t.Cleanup(func() { _ = w.Abort(errors.New("test cleanup")) })
	want := writeParts(t, w, 3)
	assert.NoError(t, w.Close())

	r, _, err := tier.Open(ctx, key)
	assert.NoError(t, err)
	got, err := io.ReadAll(r)
	assert.NoError(t, err)
	assert.NoError(t, r.Close())
	assert.True(t, bytes.Equal(want, got), "read back %d bytes, wrote %d", len(got), len(want))
}

func waitForCondition(t *testing.T, ok func() bool) bool {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if ok() {
			return true
		}
	}
	return false
}
