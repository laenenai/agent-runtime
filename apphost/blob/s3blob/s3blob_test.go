package s3blob_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/laenenai/agent-runtime/apphost/apphosttest"
	"github.com/laenenai/agent-runtime/apphost/blob"
	"github.com/laenenai/agent-runtime/apphost/blob/blobtest"
	"github.com/laenenai/agent-runtime/apphost/blob/s3blob"
	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/domain"
)

// seaweedImage is the pinned dev-stack object store (CONVENTIONS.md).
const seaweedImage = "chrislusf/seaweedfs:4.57"

// Disposable development credentials for a loopback container that lives for
// one test; the same values the dev stack uses. They are not secrets.
const (
	devAccessKey = "dev-access"
	devSecretKey = "dev-secret"
	devRegion    = "us-east-1"
)

const (
	issuerA = domain.Issuer("https://a.example")
	hashA   = domain.SkillHash("sha256:1111111111111111111111111111111111111111111111111111111111111111")
)

// seaweed is a running SeaweedFS container with its S3 gateway and a client
// that speaks to it. The harness is a copy of internal/testenv's: apphost may
// not import internal packages.
type seaweed struct {
	endpoint string
	client   *minio.Client
}

func startSeaweed(t *testing.T) *seaweed {
	t.Helper()
	if testing.Short() {
		t.Skip("s3blob conformance needs Docker")
	}
	testcontainers.SkipIfProviderIsNotHealthy(t)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)

	identity := fmt.Sprintf(
		`{"identities":[{"name":"dev","credentials":[{"accessKey":%q,"secretKey":%q}],"actions":["Admin","Read","Write","List","Tagging"]}]}`,
		devAccessKey, devSecretKey)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        seaweedImage,
			ExposedPorts: []string{"8333/tcp"},
			Cmd:          []string{"server", "-s3", "-s3.config=/etc/seaweedfs/s3.json", "-dir=/data"},
			Files: []testcontainers.ContainerFile{{
				Reader:            strings.NewReader(identity),
				ContainerFilePath: "/etc/seaweedfs/s3.json",
				FileMode:          0o444,
			}},
			WaitingFor: wait.ForListeningPort("8333/tcp").WithStartupTimeout(2 * time.Minute),
		},
		Started: true,
	})
	if err != nil {
		t.Fatalf("start SeaweedFS: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer stopCancel()
		_ = container.Terminate(stopCtx)
	})

	host, err := container.Host(ctx)
	if err != nil {
		t.Fatalf("SeaweedFS host: %v", err)
	}
	port, err := container.MappedPort(ctx, "8333/tcp")
	if err != nil {
		t.Fatalf("SeaweedFS S3 port: %v", err)
	}
	endpoint := fmt.Sprintf("%s:%s", host, port.Port())
	client, err := minio.New(endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(devAccessKey, devSecretKey, ""),
		Secure: false,
		Region: devRegion,
	})
	if err != nil {
		t.Fatalf("minio client: %v", err)
	}
	return &seaweed{endpoint: endpoint, client: client}
}

// uniqueBucket returns an unused bucket name, one per suite subtest so no
// subtest sees another's objects.
func uniqueBucket(t *testing.T) string {
	t.Helper()
	var raw [4]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatalf("bucket name entropy: %v", err)
	}
	return "apphost-blobtest-" + hex.EncodeToString(raw[:])
}

// TestS3blobConforms runs the blob conformance suite against a fresh bucket
// per subtest. The raw writer places by hand the oversize object the store's
// own Put would refuse.
func TestS3blobConforms(t *testing.T) {
	sw := startSeaweed(t)
	var bucket string
	blobtest.RunBlobSuite(t, func(t *testing.T) blob.Store {
		bucket = uniqueBucket(t)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := sw.client.MakeBucket(ctx, bucket, minio.MakeBucketOptions{Region: devRegion}); err != nil {
			t.Fatalf("create bucket: %v", err)
		}
		store, err := s3blob.New(context.Background(), s3blob.Config{
			Endpoint: sw.endpoint, Bucket: bucket, Region: devRegion,
			Credentials: config.NewS3Credentials(devAccessKey, devSecretKey), Secure: false,
		})
		if err != nil {
			t.Fatalf("New(): %v", err)
		}
		return store
	}, blobtest.WithRawWrite(func(t *testing.T, _ blob.Store, k blob.Key, data []byte) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if _, err := sw.client.PutObject(ctx, bucket, k.String(), bytes.NewReader(data), int64(len(data)), minio.PutObjectOptions{}); err != nil {
			t.Fatalf("raw write: %v", err)
		}
	}))
}

// TestS3blobConfigRedaction pins that s3blob.Config, which names an S3
// endpoint, a bucket and static credentials, renders as a fixed redaction
// marker in every way Go can render it. The endpoint and the bucket are on
// the never-log list (ADR 0010 §11), and the credentials are key material.
func TestS3blobConfigRedaction(t *testing.T) {
	cfg := s3blob.Config{
		Endpoint:    "https://s3.canary-endpoint.example:9443",
		Bucket:      "canary-bucket-4f2d81",
		Region:      "canary-region-7c5e19",
		Credentials: config.NewS3Credentials("canary-access-9d37f2", "canary-secret-q81x6m"),
		Secure:      true,
	}
	if cfg.Endpoint != "https://s3.canary-endpoint.example:9443" || cfg.Bucket != "canary-bucket-4f2d81" {
		t.Fatal("Config fields lost their values")
	}
	for _, material := range []string{
		"https://s3.canary-endpoint.example:9443",
		"s3.canary-endpoint.example",
		"canary-bucket-4f2d81",
		"canary-region-7c5e19",
		"canary-access-9d37f2",
		"canary-secret-q81x6m",
	} {
		apphosttest.NoSecretLeaksInAnyRendering(t, cfg, []byte(material))
	}
	apphosttest.RendersOnlyARedactionMarker(t, cfg)
}

// TestS3blobErrorsHideURL pins that a failing backend surfaces as an
// availability error whose text names neither the endpoint nor the bucket.
//
// The backend is an HTTPS client against a plain-HTTP server: that failure is
// the one minio does not retry, so the raw error the adapter would otherwise
// wrap quotes the full request URL, endpoint and bucket included. A
// connection-refused endpoint cannot pin this: minio retries network errors
// until the context deadline, and the deadline error carries no URL at all.
func TestS3blobErrorsHideURL(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer plain.Close()
	const bucket = "leak-canary-bucket"
	endpoint := strings.TrimPrefix(plain.URL, "http://")
	store, err := s3blob.New(context.Background(), s3blob.Config{
		Endpoint: endpoint, Bucket: bucket, Region: devRegion,
		Credentials: config.NewS3Credentials("access", "secret"), Secure: true,
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	key := blob.KeyFor(issuerA, hashA)

	_, getErr := store.Get(ctx, key)
	if getErr == nil {
		t.Fatal("Get against a broken backend succeeded")
	}
	if !errors.Is(getErr, blob.ErrUnavailable) {
		t.Errorf("Get error = %v, want ErrUnavailable", getErr)
	}
	if strings.Contains(getErr.Error(), endpoint) || strings.Contains(getErr.Error(), bucket) {
		t.Errorf("Get error leaks the endpoint or bucket: %v", getErr)
	}

	putErr := store.Put(ctx, key, []byte("bundle"))
	if putErr == nil {
		t.Fatal("Put against a broken backend succeeded")
	}
	if !errors.Is(putErr, blob.ErrUnavailable) {
		t.Errorf("Put error = %v, want ErrUnavailable", putErr)
	}
	if strings.Contains(putErr.Error(), endpoint) || strings.Contains(putErr.Error(), bucket) {
		t.Errorf("Put error leaks the endpoint or bucket: %v", putErr)
	}
}
