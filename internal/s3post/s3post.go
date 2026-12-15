// Package s3post signs S3 POST policies (browser-style presigned uploads).
//
// The app owns its bucket and the policy; the runtime only holds the signed
// fields for one run. The signature covers the policy document, so the runtime
// cannot widen the key prefix, the size range or the expiry without the app's
// secret. Development's issuer is the reference implementation of what the
// app's backend does.
package s3post

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// DefaultRegion is the SigV4 region for a local SeaweedFS and a sensible
// fallback for an app whose endpoint does not name a region.
const DefaultRegion = "us-east-1"

// Config identifies the endpoint and the credential that signs for it.
type Config struct {
	// Endpoint is the scheme and host of the S3 endpoint (no bucket).
	Endpoint string
	// Bucket is the bucket the policy uploads into.
	Bucket string
	// AccessKey and SecretKey are the app's S3 credential. The secret never
	// leaves this package in an error or a log line.
	AccessKey string
	SecretKey string
	// Region defaults to DefaultRegion.
	Region string
}

// Policy is one signed POST policy: where to post, and the fields (including
// the signature) to send with the file part.
type Policy struct {
	// URL is the bucket's POST endpoint.
	URL string
	// Fields are the signed form fields. Fields["key"] is a template: the
	// literal ${filename} is replaced with the uploaded file's name.
	Fields map[string]string
	// Expires is when the policy's own expiration passes.
	Expires time.Time
}

// Sign builds and signs a POST policy for keyTemplate. The template must
// contain ${filename}; the policy allows any key that starts with everything
// before it, and enforces [0, maxBytes].
//
// now is the signing instant; expired policies are still signed so a caller
// can test that the storage refuses them.
func Sign(cfg Config, keyTemplate string, maxBytes int64, ttl time.Duration, now time.Time) (Policy, error) {
	if cfg.Endpoint == "" || cfg.Bucket == "" || cfg.AccessKey == "" || cfg.SecretKey == "" {
		return Policy{}, errors.New("s3post: endpoint, bucket, access key and secret key are required")
	}
	if !strings.Contains(keyTemplate, "${filename}") {
		return Policy{}, errors.New("s3post: key template must contain ${filename}")
	}
	if maxBytes <= 0 {
		return Policy{}, errors.New("s3post: max bytes must be positive")
	}
	endpoint, err := url.Parse(cfg.Endpoint)
	if err != nil || endpoint.Scheme == "" || endpoint.Host == "" {
		return Policy{}, errors.New("s3post: endpoint must be an absolute URL")
	}
	if endpoint.User != nil {
		return Policy{}, errors.New("s3post: endpoint must not carry userinfo")
	}
	region := cfg.Region
	if region == "" {
		region = DefaultRegion
	}

	now = now.UTC()
	expires := now.Add(ttl)
	date := now.Format("20060102")
	amzDate := now.Format("20060102T150405Z")
	credential := fmt.Sprintf("%s/%s/%s/s3/aws4_request", cfg.AccessKey, date, region)

	prefix, _, _ := strings.Cut(keyTemplate, "${filename}")
	conditions := []any{
		map[string]string{"bucket": cfg.Bucket},
		[]string{"starts-with", "$key", prefix},
		[]any{"content-length-range", 0, maxBytes},
		map[string]string{"x-amz-algorithm": "AWS4-HMAC-SHA256"},
		map[string]string{"x-amz-credential": credential},
		map[string]string{"x-amz-date": amzDate},
	}
	document := struct {
		Expiration string `json:"expiration"`
		Conditions []any  `json:"conditions"`
	}{
		Expiration: expires.Format("2006-01-02T15:04:05Z"),
		Conditions: conditions,
	}
	raw, err := json.Marshal(document)
	if err != nil {
		return Policy{}, fmt.Errorf("s3post: encode policy: %w", err)
	}
	encoded := base64.StdEncoding.EncodeToString(raw)

	return Policy{
		URL: strings.TrimRight(cfg.Endpoint, "/") + "/" + cfg.Bucket,
		Fields: map[string]string{
			"key":              keyTemplate,
			"policy":           encoded,
			"x-amz-algorithm":  "AWS4-HMAC-SHA256",
			"x-amz-credential": credential,
			"x-amz-date":       amzDate,
			"x-amz-signature":  signature(cfg.SecretKey, date, region, encoded),
		},
		Expires: expires,
	}, nil
}

// signature derives the SigV4 signing key and signs the base64 policy.
func signature(secret, date, region, policy string) string {
	key := hmacSHA256([]byte("AWS4"+secret), date)
	key = hmacSHA256(key, region)
	key = hmacSHA256(key, "s3")
	key = hmacSHA256(key, "aws4_request")
	return hex.EncodeToString(hmacSHA256(key, policy))
}

func hmacSHA256(key []byte, message string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(message))
	return mac.Sum(nil)
}
