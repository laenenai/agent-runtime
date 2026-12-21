package main

import (
	"encoding/json"
	"net/http"
	"regexp"
	"time"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/natsx"
)

const (
	// watchTTL is the contract's longest watch-token lifetime (§2.2, §2.7).
	watchTTL = 60 * time.Second
	// commandTTL is the contract's longest approval or control command
	// lifetime (§2.7, §9, §10).
	commandTTL = 300 * time.Second
)

// confirmationRE is the contract's confirmation phrase shape (§9, change P-1).
var confirmationRE = regexp.MustCompile(`^[\x20-\x7E]{0,200}$`)

// watchRequest asks for one watch token: the run to watch in one tenant.
type watchRequest struct {
	Tenant string `json:"tenant"`
	Run    string `json:"run"`
}

// devWatch is the wire form of an app-watch+jwt token (§2.2).
type devWatch struct {
	Iss    string `json:"iss"`
	Aud    string `json:"aud"`
	Tenant string `json:"tenant"`
	Run    string `json:"run"`
	JTI    string `json:"jti"`
	IAT    int64  `json:"iat"`
	EXP    int64  `json:"exp"`
}

// approvalRequest asks for one approval command. Thread is App's thread id,
// mjti the jti of the message token that started the run, and action_hash the
// hash from the run's approval.requested event.
type approvalRequest struct {
	Tenant       string `json:"tenant"`
	Thread       string `json:"thread"`
	MJTI         string `json:"mjti"`
	Run          string `json:"run"`
	Approval     string `json:"approval"`
	ActionHash   string `json:"action_hash"`
	Approver     string `json:"approver"`
	Decision     string `json:"decision"`
	Confirmation string `json:"confirmation"`
}

// devApproval is the wire form of an app-approval+jwt command (§9). It has no
// nbf: the runtime refuses one as an unknown member.
type devApproval struct {
	Iss          string `json:"iss"`
	Aud          string `json:"aud"`
	Tenant       string `json:"tenant"`
	Thread       string `json:"thread"`
	MJTI         string `json:"mjti"`
	Run          string `json:"run"`
	Approval     string `json:"approval"`
	ActionHash   string `json:"action_hash"`
	Approver     string `json:"approver"`
	Decision     string `json:"decision"`
	Confirmation string `json:"confirmation"`
	JTI          string `json:"jti"`
	IAT          int64  `json:"iat"`
	EXP          int64  `json:"exp"`
}

// controlRequest asks for one control command. The dev issuer signs only the
// two thread actions the CLI offers: cancel_run (with the run's mjti) and
// end_thread.
type controlRequest struct {
	Tenant string `json:"tenant"`
	Action string `json:"action"`
	Thread string `json:"thread"`
	MJTI   string `json:"mjti"`
}

// devControlTarget is the wire form of a thread control target (§10, §10a).
type devControlTarget struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	MJTI string `json:"mjti,omitempty"`
}

// devControl is the wire form of an app-control+jwt command (§10).
type devControl struct {
	Iss     string           `json:"iss"`
	Aud     string           `json:"aud"`
	Tenant  string           `json:"tenant"`
	Action  string           `json:"action"`
	Target  devControlTarget `json:"target"`
	Seq     int64            `json:"seq"`
	Decided int64            `json:"decided"`
	JTI     string           `json:"jti"`
	IAT     int64            `json:"iat"`
	EXP     int64            `json:"exp"`
}

// decodeStrict reads one bounded JSON body that names only known fields.
func decodeStrict(w http.ResponseWriter, r *http.Request, into any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(into) == nil
}

// writeSigned answers with one signed object in the token response shape.
func writeSigned(w http.ResponseWriter, raw, jti string, expires time.Time, ttl time.Duration) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(tokenResponse{
		Token:     raw,
		JTI:       jti,
		ExpiresAt: expires.UTC(),
		ExpiresIn: int(ttl.Seconds()),
	})
}

// signFresh marshals the payload built for a fresh jti and time, signs it with
// typ and answers it. build gets the jti, iat and exp to put in the object.
func (d *devIssuer) signFresh(w http.ResponseWriter, typ string, ttl time.Duration, build func(jti string, now, exp time.Time) any) {
	jti, err := newJTI()
	if err != nil {
		http.Error(w, "cannot sign the object", http.StatusInternalServerError)
		return
	}
	now := time.Now()
	expires := now.Add(ttl)
	payload, err := json.Marshal(build(jti, now, expires))
	if err != nil {
		http.Error(w, "cannot sign the object", http.StatusInternalServerError)
		return
	}
	raw, err := d.signApp(typ, payload)
	if err != nil {
		http.Error(w, "cannot sign the object", http.StatusInternalServerError)
		return
	}
	writeSigned(w, raw, jti, expires, ttl)
}

// serveWatch signs one watch token for WatchRun. jti is fresh for every
// request, so each token opens one stream.
func (d *devIssuer) serveWatch(w http.ResponseWriter, r *http.Request) {
	var req watchRequest
	if !decodeStrict(w, r, &req) {
		badRequest(w, "request body must be JSON with tenant and run")
		return
	}
	if !natsx.ValidID(req.Tenant) {
		badRequest(w, "tenant must be a valid identifier")
		return
	}
	if !natsx.ValidID(req.Run) {
		badRequest(w, "run must be a valid identifier")
		return
	}
	d.signFresh(w, "app-watch+jwt", watchTTL, func(jti string, now, exp time.Time) any {
		return devWatch{
			Iss: d.issuer, Aud: d.deploymentID,
			Tenant: req.Tenant, Run: req.Run,
			JTI: jti, IAT: now.Unix(), EXP: exp.Unix(),
		}
	})
}

// serveApproval signs one approval command for Approve. The dev issuer stands
// in for App's live approver check: it signs whatever the local caller asks.
func (d *devIssuer) serveApproval(w http.ResponseWriter, r *http.Request) {
	var req approvalRequest
	if !decodeStrict(w, r, &req) {
		badRequest(w, "request body must be JSON with tenant, thread, mjti, run, approval, action_hash, approver and decision")
		return
	}
	for _, id := range []struct{ name, value string }{
		{"tenant", req.Tenant}, {"run", req.Run}, {"approval", req.Approval}, {"approver", req.Approver},
	} {
		if !natsx.ValidID(id.value) {
			badRequest(w, id.name+" must be a valid identifier")
			return
		}
	}
	if !appauth.ValidThreadID(req.Thread) {
		badRequest(w, "thread must be a valid thread id")
		return
	}
	if !appauth.ValidThreadID(req.MJTI) {
		badRequest(w, "mjti must be a valid identifier")
		return
	}
	if !inputsDigestRE.MatchString(req.ActionHash) {
		badRequest(w, "action_hash must be a sha256 digest")
		return
	}
	if req.Decision != "approve" && req.Decision != "reject" {
		badRequest(w, "decision must be approve or reject")
		return
	}
	if !confirmationRE.MatchString(req.Confirmation) {
		badRequest(w, "confirmation must be printable ASCII of at most 200 characters")
		return
	}
	d.signFresh(w, "app-approval+jwt", commandTTL, func(jti string, now, exp time.Time) any {
		return devApproval{
			Iss: d.issuer, Aud: d.deploymentID,
			Tenant: req.Tenant, Thread: req.Thread, MJTI: req.MJTI,
			Run: req.Run, Approval: req.Approval, ActionHash: req.ActionHash,
			Approver: req.Approver, Decision: req.Decision, Confirmation: req.Confirmation,
			JTI: jti, IAT: now.Unix(), EXP: exp.Unix(),
		}
	})
}

// serveControl signs one control command for ApplyAppControl: cancel_run or
// end_thread on one thread. seq is the signing time in milliseconds, so a
// later command from this issuer always carries a higher one.
func (d *devIssuer) serveControl(w http.ResponseWriter, r *http.Request) {
	var req controlRequest
	if !decodeStrict(w, r, &req) {
		badRequest(w, "request body must be JSON with tenant, action and thread")
		return
	}
	if !natsx.ValidID(req.Tenant) {
		badRequest(w, "tenant must be a valid identifier")
		return
	}
	if !appauth.ValidThreadID(req.Thread) {
		badRequest(w, "thread must be a valid thread id")
		return
	}
	switch req.Action {
	case "cancel_run":
		if !appauth.ValidThreadID(req.MJTI) {
			badRequest(w, "cancel_run needs the run's mjti")
			return
		}
	case "end_thread":
		if req.MJTI != "" {
			badRequest(w, "end_thread takes no mjti")
			return
		}
	default:
		badRequest(w, "action must be cancel_run or end_thread")
		return
	}
	d.signFresh(w, "app-control+jwt", commandTTL, func(jti string, now, exp time.Time) any {
		return devControl{
			Iss: d.issuer, Aud: d.deploymentID,
			Tenant: req.Tenant, Action: req.Action,
			Target:  devControlTarget{Kind: "thread", ID: req.Thread, MJTI: req.MJTI},
			Seq:     now.UnixMilli(),
			Decided: now.Unix(),
			JTI:     jti, IAT: now.Unix(), EXP: exp.Unix(),
		}
	})
}
