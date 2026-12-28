package admin

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"unicode/utf8"

	"github.com/laenenai/agent-runtime/apphost/blob"
	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/apphost/registry"
	"github.com/laenenai/agent-runtime/apphost/store"
	"github.com/laenenai/agent-runtime/sdk/go/core/skillhash"
)

const (
	publishPath            = "/admin/v1/publish"
	maxIndexedSkillMDBytes = 256 << 10
)

type publishMetadata struct {
	App            string   `json:"app"`
	Tenant         string   `json:"tenant,omitempty"`
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	Tags           []string `json:"tags"`
	PublisherKeyID string   `json:"publisher_key_id"`
	Signature      string   `json:"signature"`
}

func (s *Server) handlePublish(w http.ResponseWriter, r *http.Request, principal Principal) {
	reader, input, ok := readPublishMetadata(w, r)
	if !ok {
		return
	}
	issuer, ok := s.issuerFor(w, principal, input.App, config.RolePublish)
	if !ok {
		return
	}
	tenant, name, field, ok := parseTenantAndName(input.Tenant, input.Name)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_argument", field)
		return
	}
	if len([]rune(input.Description)) > domain.MaxDescriptionChars || !utf8.ValidString(input.Description) {
		writeError(w, http.StatusBadRequest, "invalid_argument", "description")
		return
	}
	if len(input.Tags) > domain.MaxTags {
		writeError(w, http.StatusBadRequest, "invalid_argument", "tags")
		return
	}
	for _, tag := range input.Tags {
		if !utf8.ValidString(tag) || len([]rune(tag)) > domain.MaxTagChars {
			writeError(w, http.StatusBadRequest, "invalid_argument", "tags")
			return
		}
	}
	data, ok := readPublishBundle(w, reader)
	if !ok {
		return
	}

	result, err := skillhash.FromBundle(bytes.NewReader(data))
	if err != nil {
		writeBundleRefusal(w, err)
		return
	}
	hash, err := domain.ParseSkillHash(result.Hash)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "")
		return
	}
	publicKey, err := s.store.PublisherKey(r.Context(), issuer, domain.PublisherKeyID(input.PublisherKeyID))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusForbidden, "signature_refused", "")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "")
		return
	}
	signature, decodeErr := base64.RawURLEncoding.Strict().DecodeString(input.Signature)
	if len(input.Signature) != base64.RawURLEncoding.EncodedLen(ed25519.SignatureSize) || decodeErr != nil ||
		base64.RawURLEncoding.EncodeToString(signature) != input.Signature || !registry.VerifyPublish(publicKey, issuer, tenant, name, hash, signature) {
		writeError(w, http.StatusForbidden, "signature_refused", "")
		return
	}

	if s.blobs == nil {
		writeError(w, http.StatusInternalServerError, "internal", "")
		return
	}
	verified, key, err := blob.VerifiedPut(r.Context(), s.blobs, issuer, data)
	if err != nil {
		var refusal *skillhash.Refusal
		if errors.As(err, &refusal) {
			writeBundleRefusal(w, err)
		} else {
			writeError(w, http.StatusInternalServerError, "internal", "")
		}
		return
	}
	version, created, err := s.store.CreateVersion(r.Context(), store.NewVersion{
		Issuer: issuer, Tenant: tenant, Name: name, Hash: hash, Description: input.Description, Tags: input.Tags,
		SkillMD: indexedSkillMD(verified.Files), BlobKey: key.String(), SizeBytes: int64(len(data)),
		PublisherKeyID: domain.PublisherKeyID(input.PublisherKeyID), Signature: signature,
		PublishedBy: principal.Admin, PublishedAt: s.now(),
	})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	s.logMutation(r, principal.Admin, "skill published", input.App, publishPath)
	writeJSON(w, http.StatusOK, struct {
		Hash    domain.SkillHash    `json:"hash"`
		State   domain.VersionState `json:"state"`
		Created bool                `json:"created"`
	}{Hash: version.Hash, State: version.State, Created: created})
}

func readPublishMetadata(w http.ResponseWriter, r *http.Request) (*multipart.Reader, publishMetadata, bool) {
	var input publishMetadata
	reader, err := r.MultipartReader()
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_argument", "body")
		return nil, input, false
	}
	part, err := reader.NextPart()
	if err != nil || part.FormName() != "meta" || !partMediaType(part, "application/json") {
		writeError(w, http.StatusBadRequest, "invalid_argument", "body")
		return nil, input, false
	}
	raw, err := io.ReadAll(io.LimitReader(part, maxBodyBytes+1))
	if err != nil || len(raw) > maxBodyBytes {
		writeError(w, http.StatusBadRequest, "invalid_argument", "body")
		return nil, input, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_argument", "body")
		return nil, input, false
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_argument", "body")
		return nil, input, false
	}
	return reader, input, true
}

func readPublishBundle(w http.ResponseWriter, reader *multipart.Reader) ([]byte, bool) {
	part, err := reader.NextPart()
	if err != nil || part.FormName() != "bundle" || !partMediaType(part, "application/gzip") {
		writeError(w, http.StatusBadRequest, "invalid_argument", "bundle")
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(part, blob.MaxBundleBytes+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_argument", "bundle")
		return nil, false
	}
	// An oversized archive goes through skillhash so the contract's precise
	// compressed_too_large refusal is preserved instead of being flattened into
	// a generic multipart size error. The byte slice holds only the cap plus one.
	if _, err := reader.NextPart(); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_argument", "body")
		return nil, false
	}
	return data, true
}

func partMediaType(part *multipart.Part, want string) bool {
	mediaType, _, err := mime.ParseMediaType(part.Header.Get("Content-Type"))
	return err == nil && mediaType == want
}

func writeBundleRefusal(w http.ResponseWriter, err error) {
	refusal := &skillhash.Refusal{}
	reason := "invalid_bundle"
	if errors.As(err, &refusal) {
		reason = refusal.Code
	}
	writeJSON(w, http.StatusBadRequest, ErrorBody{Code: "bundle_refused", Reason: reason})
}

func indexedSkillMD(files []skillhash.File) string {
	for _, file := range files {
		if file.Path != "SKILL.md" {
			continue
		}
		data := file.Data
		if len(data) > maxIndexedSkillMDBytes {
			data = data[:maxIndexedSkillMDBytes]
		}
		end := 0
		for end < len(data) {
			r, size := utf8.DecodeRune(data[end:])
			if r == utf8.RuneError && size == 1 {
				break
			}
			end += size
		}
		return string(data[:end])
	}
	return ""
}
