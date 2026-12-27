// Package s3blob is the S3 blob.Store adapter, for SeaweedFS in the dev
// stack and for the production bucket. The blobtest suite is the
// authoritative definition of its behavior.
//
// No error from this package carries the endpoint URL or the bucket name:
// they are configuration, not diagnostics, and minio's own errors quote
// both. Backend failures surface as blob.ErrUnavailable and missing objects
// as blob.ErrNotFound, so a caller never branches on adapter shapes.
package s3blob

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	"github.com/laenenai/agent-runtime/apphost/blob"
	"github.com/laenenai/agent-runtime/apphost/config"
)

var errInvalidKey = errors.New("apphost/blob/s3blob: invalid key")

// Config is the S3 endpoint, bucket and static credentials. It renders as a
// fixed redaction marker: the endpoint and the bucket are on ADR 0010 §11's
// never-log list, and the credentials are key material.
type Config struct {
	Endpoint    string
	Bucket      string
	Region      string
	Credentials config.S3Credentials
	Secure      bool
}

// String redacts Config because it names an S3 endpoint, a bucket and static
// credentials.
func (c Config) String() string { return "s3blob.Config(redacted)" }

// Format redacts every fmt verb because Config names an S3 endpoint.
func (c Config) Format(state fmt.State, _ rune) { writeRedacted(state, c.String()) }

// MarshalJSON redacts Config rather than serialising the endpoint and bucket.
func (c Config) MarshalJSON() ([]byte, error) { return json.Marshal(c.String()) }

// LogValue redacts Config in structured logs.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

func writeRedacted(state fmt.State, placeholder string) {
	_, _ = io.WriteString(state, placeholder)
}

// Store is a blob.Store over one S3 bucket.
type Store struct {
	client *minio.Client
	bucket string
}

// New returns a store over cfg's bucket. It does not dial the endpoint; the
// first operation fails if the endpoint is unreachable.
func New(_ context.Context, cfg Config) (*Store, error) {
	client, err := minio.New(cfg.Endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(cfg.Credentials.AccessKeyID(), cfg.Credentials.SecretAccessKey(), ""),
		Secure: cfg.Secure,
		Region: cfg.Region,
	})
	if err != nil {
		// minio's parse error quotes the endpoint; it is never echoed.
		return nil, errors.New("apphost/blob/s3blob: invalid endpoint")
	}
	return &Store{client: client, bucket: cfg.Bucket}, nil
}

// Put stores data under k unless the object is already there: the first
// writer wins and the existing bytes are left as they are. The object is
// statted first and written only on NoSuchKey, so an existing key is never
// rewritten.
func (s *Store) Put(ctx context.Context, k blob.Key, data []byte) error {
	if k == (blob.Key{}) {
		return errInvalidKey
	}
	if len(data) > blob.MaxBundleBytes {
		return blob.ErrTooLarge
	}
	name := k.String()
	_, statErr := s.client.StatObject(ctx, s.bucket, name, minio.StatObjectOptions{})
	if statErr == nil {
		return nil // first writer wins
	}
	if !isNoSuchKey(statErr) {
		return unavailable("stat object")
	}
	if _, err := s.client.PutObject(ctx, s.bucket, name, bytes.NewReader(data), int64(len(data)), minio.PutObjectOptions{}); err != nil {
		return unavailable("put object")
	}
	return nil
}

// Get returns the bytes under k, reading at most MaxBundleBytes+1: a larger
// object is ErrTooLarge, a missing one ErrNotFound.
func (s *Store) Get(ctx context.Context, k blob.Key) ([]byte, error) {
	if k == (blob.Key{}) {
		return nil, errInvalidKey
	}
	object, err := s.client.GetObject(ctx, s.bucket, k.String(), minio.GetObjectOptions{})
	if err != nil {
		if isNoSuchKey(err) {
			return nil, blob.ErrNotFound
		}
		return nil, unavailable("get object")
	}
	defer func() { _ = object.Close() }()
	data, readErr := io.ReadAll(io.LimitReader(object, blob.MaxBundleBytes+1))
	if readErr != nil {
		if isNoSuchKey(readErr) {
			return nil, blob.ErrNotFound
		}
		return nil, unavailable("read object")
	}
	if len(data) > blob.MaxBundleBytes {
		return nil, blob.ErrTooLarge
	}
	return data, nil
}

// Ping reports whether the bucket is reachable.
func (s *Store) Ping(ctx context.Context) error {
	exists, err := s.client.BucketExists(ctx, s.bucket)
	if err != nil {
		return unavailable("bucket exists")
	}
	if !exists {
		return fmt.Errorf("apphost/blob/s3blob: bucket missing: %w", blob.ErrUnavailable)
	}
	return nil
}

// isNoSuchKey maps the backend's missing-object signal onto the port's
// ErrNotFound. Both the S3 error code and a bare 404 are accepted: object
// stores disagree on which one a missing key produces.
func isNoSuchKey(err error) bool {
	var resp minio.ErrorResponse
	if errors.As(err, &resp) {
		return resp.Code == "NoSuchKey" || resp.StatusCode == http.StatusNotFound
	}
	return false
}

// unavailable reports a backend failure as ErrUnavailable and drops the
// cause on purpose: minio's errors quote the endpoint URL and the bucket
// name, and no sanitiser can be trusted to strip every encoding of them.
func unavailable(op string) error {
	return fmt.Errorf("apphost/blob/s3blob: %s: %w", op, blob.ErrUnavailable)
}
