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
	"sort"
	"strconv"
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

// maxPresignTTL is SigV4's ceiling on X-Amz-Expires: seven days.
const maxPresignTTL = 7 * 24 * time.Hour

// PresignGet returns a path-style presigned GET URL for key, valid for ttl
// from now. It uses the AWS SigV4 query form, which needs no request body and
// no SDK. The credential covers only this key and this host; the caller keeps
// the returned URL out of logs, errors and events.
//
// now is the signing instant, as in Sign: a caller may presign in the past to
// test that the storage refuses it.
func PresignGet(cfg Config, key string, ttl time.Duration, now time.Time) (string, error) {
	if cfg.Endpoint == "" || cfg.Bucket == "" || cfg.AccessKey == "" || cfg.SecretKey == "" {
		return "", errors.New("s3post: endpoint, bucket, access key and secret key are required")
	}
	if key == "" || strings.HasPrefix(key, "/") {
		return "", errors.New("s3post: key must be a relative object key")
	}
	if ttl <= 0 || ttl > maxPresignTTL {
		return "", errors.New("s3post: presign ttl must be positive and at most 7 days")
	}
	seconds := int64(ttl / time.Second)
	if seconds == 0 {
		return "", errors.New("s3post: presign ttl must be at least one second")
	}
	endpoint, err := url.Parse(cfg.Endpoint)
	if err != nil || endpoint.Scheme == "" || endpoint.Host == "" {
		return "", errors.New("s3post: endpoint must be an absolute URL")
	}
	if endpoint.User != nil {
		return "", errors.New("s3post: endpoint must not carry userinfo")
	}
	if endpoint.Path != "" && endpoint.Path != "/" {
		return "", errors.New("s3post: endpoint must not carry a path")
	}
	if endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return "", errors.New("s3post: endpoint must not carry a query or fragment")
	}
	region := cfg.Region
	if region == "" {
		region = DefaultRegion
	}

	now = now.UTC()
	date := now.Format("20060102")
	amzDate := now.Format("20060102T150405Z")
	scope := fmt.Sprintf("%s/%s/s3/aws4_request", date, region)
	credential := cfg.AccessKey + "/" + scope

	canonicalURI := "/" + awsEncode(cfg.Bucket) + "/" + encodePath(key)
	params := map[string]string{
		"X-Amz-Algorithm":     "AWS4-HMAC-SHA256",
		"X-Amz-Credential":    credential,
		"X-Amz-Date":          amzDate,
		"X-Amz-Expires":       strconv.FormatInt(seconds, 10),
		"X-Amz-SignedHeaders": "host",
	}
	canonicalQuery := canonicalQuery(params)

	// The canonical request signs the host header exactly as it is sent: a
	// non-default port is part of it.
	canonicalRequest := strings.Join([]string{
		httpMethodGet,
		canonicalURI,
		canonicalQuery,
		"host:" + endpoint.Host + "\n",
		"host",
		unsignedPayload,
	}, "\n")
	hashed := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(hashed[:]),
	}, "\n")

	signingKey := hmacSHA256([]byte("AWS4"+cfg.SecretKey), date)
	signingKey = hmacSHA256(signingKey, region)
	signingKey = hmacSHA256(signingKey, "s3")
	signingKey = hmacSHA256(signingKey, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))

	return endpoint.Scheme + "://" + endpoint.Host + canonicalURI + "?" + canonicalQuery + "&X-Amz-Signature=" + signature, nil
}

const (
	httpMethodGet   = "GET"
	unsignedPayload = "UNSIGNED-PAYLOAD"
)

// canonicalQuery renders AWS's required form: parameters sorted by name, each
// name and value URI-encoded with the SigV4 unreserved set.
func canonicalQuery(params map[string]string) string {
	names := make([]string, 0, len(params))
	for name := range params {
		names = append(names, name)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		parts = append(parts, awsEncode(name)+"="+awsEncode(params[name]))
	}
	return strings.Join(parts, "&")
}

// encodePath encodes each segment of an object key, preserving the separators.
func encodePath(key string) string {
	parts := strings.Split(key, "/")
	for i, part := range parts {
		parts[i] = awsEncode(part)
	}
	return strings.Join(parts, "/")
}

// awsEncode is SigV4's URI encoding: everything except the unreserved
// characters is percent-encoded, with uppercase hex.
func awsEncode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteString("%")
		b.WriteString(strings.ToUpper(hex.EncodeToString([]byte{c})))
	}
	return b.String()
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
