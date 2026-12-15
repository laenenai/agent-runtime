package testenv

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// SeaweedFSImage is the pinned server image the dev stack and the tests use.
const SeaweedFSImage = "chrislusf/seaweedfs:4.57"

// SeaweedS3AccessKey and SeaweedS3SecretKey are the disposable development
// credentials. They are not secrets: the container is loopback-only and lives
// for one test.
const (
	SeaweedS3AccessKey = "dev-access"
	SeaweedS3SecretKey = "dev-secret"
	SeaweedS3Bucket    = "app-artifacts"
)

// SeaweedFS starts a SeaweedFS master, volume server, filer and S3 gateway in
// one container, with volume-data encryption at rest and the app-artifacts
// bucket created. It skips under -short, like every Docker-backed test.
type SeaweedFS struct {
	// S3URL is the S3 endpoint, e.g. http://127.0.0.1:49153.
	S3URL string
	// FilerURL reads objects without signing: <filer>/buckets/<bucket>/<key>.
	// It is the test's way to prove what actually landed in the store.
	FilerURL string
	// AccessKey and SecretKey are what the S3 gateway accepts.
	AccessKey string
	SecretKey string
	// Bucket is the bucket the helper created.
	Bucket string
}

// StartSeaweedFS starts the container and returns its endpoints.
func StartSeaweedFS(t *testing.T) *SeaweedFS {
	t.Helper()
	if testing.Short() {
		t.Skip("SeaweedFS needs Docker")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)

	config := fmt.Sprintf(`{"identities":[{"name":"dev","credentials":[{"accessKey":%q,"secretKey":%q}],"actions":["Admin","Read","Write","List","Tagging"]}]}`,
		SeaweedS3AccessKey, SeaweedS3SecretKey)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        SeaweedFSImage,
			ExposedPorts: []string{"8333/tcp", "8888/tcp"},
			Cmd: []string{
				"server",
				"-s3",
				"-s3.config=/etc/seaweedfs/s3.json",
				"-dir=/data",
				// The baseline under the end-to-end layer: the volume files
				// themselves are encrypted on disk.
				"-filer.encryptVolumeData",
			},
			Files: []testcontainers.ContainerFile{{
				Reader:            strings.NewReader(config),
				ContainerFilePath: "/etc/seaweedfs/s3.json",
				FileMode:          0o444,
			}},
			WaitingFor: wait.ForListeningPort("8333/tcp").WithStartupTimeout(2 * time.Minute),
		},
		Started: true,
	})
	if err != nil {
		t.Fatalf("testenv: start SeaweedFS: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer stopCancel()
		_ = container.Terminate(stopCtx)
	})

	host, err := container.Host(ctx)
	if err != nil {
		t.Fatalf("testenv: SeaweedFS host: %v", err)
	}
	s3Port, err := container.MappedPort(ctx, "8333/tcp")
	if err != nil {
		t.Fatalf("testenv: SeaweedFS S3 port: %v", err)
	}
	filerPort, err := container.MappedPort(ctx, "8888/tcp")
	if err != nil {
		t.Fatalf("testenv: SeaweedFS filer port: %v", err)
	}

	sw := &SeaweedFS{
		S3URL:     fmt.Sprintf("http://%s:%s", host, s3Port.Port()),
		FilerURL:  fmt.Sprintf("http://%s:%s", host, filerPort.Port()),
		AccessKey: SeaweedS3AccessKey,
		SecretKey: SeaweedS3SecretKey,
		Bucket:    SeaweedS3Bucket,
	}
	sw.createBucket(ctx, t, container)
	return sw
}

// createBucket asks SeaweedFS's own shell to make the bucket. The S3 gateway
// shares the master's metadata, so the bucket is immediately visible.
func (s *SeaweedFS) createBucket(ctx context.Context, t *testing.T, c testcontainers.Container) {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for {
		code, out, err := c.Exec(ctx, []string{
			"sh", "-c",
			fmt.Sprintf(`echo "s3.bucket.create -name %s" | weed shell -master=127.0.0.1:9333`, s.Bucket),
		})
		var text string
		if out != nil {
			if b, readErr := io.ReadAll(io.LimitReader(out, 1<<20)); readErr == nil {
				text = string(b)
			}
		}
		if err == nil && code == 0 && strings.Contains(text, "created bucket") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("testenv: create SeaweedFS bucket: code=%d err=%v out=%s", code, err, text)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("testenv: create SeaweedFS bucket: %v", ctx.Err())
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// Object reads one object through the filer, by its S3 key. It is what a test
// uses to inspect the bytes that actually landed in storage.
func (s *SeaweedFS) Object(t *testing.T, key string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.FilerURL+"/buckets/"+s.Bucket+"/"+key, nil)
	if err != nil {
		t.Fatalf("testenv: build object GET: %v", err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("testenv: read object: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != 200 {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		t.Fatalf("testenv: read object %q: status %d: %s", key, res.StatusCode, body)
	}
	data, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("testenv: read object body: %v", err)
	}
	return data
}
