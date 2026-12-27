package callbacks

import (
	"errors"
	"net/http"
	"strings"

	"connectrpc.com/connect"

	agentsconnect "github.com/laenenai/agent-runtime/sdk/go/gen/app/agents/v1/v1connect"
	connectionsconnect "github.com/laenenai/agent-runtime/sdk/go/gen/app/connections/v1/v1connect"
	filesconnect "github.com/laenenai/agent-runtime/sdk/go/gen/app/files/v1/v1connect"
	memoryconnect "github.com/laenenai/agent-runtime/sdk/go/gen/app/memory/v1/v1connect"
	skillsconnect "github.com/laenenai/agent-runtime/sdk/go/gen/app/skills/v1/v1connect"
	threadsconnect "github.com/laenenai/agent-runtime/sdk/go/gen/app/threads/v1/v1connect"
)

// HandlerConfig configures one capability handler. Audience is the audience
// configured for that capability in the app's issuer entry.
type HandlerConfig struct {
	Verifier *Verifier
	Audience string
}

type methodExpect struct {
	kind    tokenKind
	scope   string
	actKind string
}

type capabilityHandler struct {
	inner       http.Handler
	methods     map[string]methodExpect
	verifier    *Verifier
	audience    string
	errorWriter *connect.ErrorWriter
}

func (h *capabilityHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	expect, known := h.methods[r.URL.Path]
	if !known {
		h.inner.ServeHTTP(w, r)
		return
	}
	raw, ok := bearerToken(r.Header.Get("Authorization"))
	if !ok {
		h.refuse(w, r)
		return
	}
	// Call tokens go through the exported VerifyCall, the same
	// implementation an app-side listener uses, so one token is judged one
	// way everywhere (agent-runtime lead, answer 2).
	var claims Claims
	var err error
	if expect.kind == kindCall {
		claims, err = h.verifier.VerifyCall(r.Context(), raw, h.audience, expect.scope, expect.actKind)
	} else {
		claims, err = h.verifier.verify(r.Context(), raw, expect.kind, h.audience, expect.scope, expect.actKind)
	}
	if err != nil {
		h.refuse(w, r)
		return
	}
	h.inner.ServeHTTP(w, r.WithContext(withClaims(r.Context(), claims)))
}

func (h *capabilityHandler) refuse(w http.ResponseWriter, r *http.Request) {
	_ = h.errorWriter.Write(w, r, connect.NewError(connect.CodeUnauthenticated, errors.New("the call token was refused")))
}

func bearerToken(value string) (string, bool) {
	scheme, token, found := strings.Cut(value, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	return token, token != ""
}

func buildHandler(inner http.Handler, methods map[string]methodExpect, cfg HandlerConfig) (http.Handler, error) {
	if cfg.Verifier == nil || cfg.Audience == "" || inner == nil {
		return nil, errBadHandlerCfg
	}
	return &capabilityHandler{
		inner:       inner,
		methods:     methods,
		verifier:    cfg.Verifier,
		audience:    cfg.Audience,
		errorWriter: connect.NewErrorWriter(),
	}, nil
}

// NewContextHandler returns the app's context capability handler: the
// ThreadSettingsDelivery and AgentContext services, with threads.settings and
// run.context call-token verification.
func NewContextHandler(settings threadsconnect.ThreadSettingsDeliveryHandler, agent agentsconnect.AgentContextHandler, cfg HandlerConfig, opts ...connect.HandlerOption) (http.Handler, error) {
	if settings == nil || agent == nil {
		return nil, errBadHandlerCfg
	}
	settingsPath, settingsHandler := threadsconnect.NewThreadSettingsDeliveryHandler(settings, opts...)
	agentPath, agentHandler := agentsconnect.NewAgentContextHandler(agent, opts...)
	mux := http.NewServeMux()
	mux.Handle(settingsPath, settingsHandler)
	mux.Handle(agentPath, agentHandler)
	return buildHandler(mux, map[string]methodExpect{
		threadsconnect.ThreadSettingsDeliveryGetThreadSettingsProcedure: {kind: kindCall, scope: "threads.settings", actKind: "runtime"},
		agentsconnect.AgentContextGetRunContextProcedure:                {kind: kindCall, scope: "run.context", actKind: "runtime"},
	}, cfg)
}

// NewSkillsHandler returns the app's skills capability handler for
// SkillDelivery, verifying the skills.status and skills.search call tokens.
func NewSkillsHandler(skills skillsconnect.SkillDeliveryHandler, cfg HandlerConfig, opts ...connect.HandlerOption) (http.Handler, error) {
	if skills == nil {
		return nil, errBadHandlerCfg
	}
	path, inner := skillsconnect.NewSkillDeliveryHandler(skills, opts...)
	mux := http.NewServeMux()
	mux.Handle(path, inner)
	return buildHandler(mux, map[string]methodExpect{
		skillsconnect.SkillDeliveryGetSuggestedSkillsProcedure: {kind: kindCall, scope: "skills.status", actKind: "runtime"},
		skillsconnect.SkillDeliveryGetStatusProcedure:          {kind: kindCall, scope: "skills.status", actKind: "runtime"},
		skillsconnect.SkillDeliverySearchSkillsProcedure:       {kind: kindCall, scope: "skills.search", actKind: "runtime"},
	}, cfg)
}

// NewMemoryHandler returns the app's memory capability handler: MemoryTools
// and DataTools, accepting the skill or tool actors their scopes allow.
func NewMemoryHandler(memory memoryconnect.MemoryToolsHandler, data memoryconnect.DataToolsHandler, cfg HandlerConfig, opts ...connect.HandlerOption) (http.Handler, error) {
	if memory == nil || data == nil {
		return nil, errBadHandlerCfg
	}
	memoryPath, memoryHandler := memoryconnect.NewMemoryToolsHandler(memory, opts...)
	dataPath, dataHandler := memoryconnect.NewDataToolsHandler(data, opts...)
	mux := http.NewServeMux()
	mux.Handle(memoryPath, memoryHandler)
	mux.Handle(dataPath, dataHandler)
	return buildHandler(mux, map[string]methodExpect{
		memoryconnect.MemoryToolsSearchMemoryProcedure: {kind: kindCall, scope: "memory.search"},
		memoryconnect.MemoryToolsWriteMemoryProcedure:  {kind: kindCall, scope: "memory.write"},
		memoryconnect.MemoryToolsForgetMemoryProcedure: {kind: kindCall, scope: "memory.forget"},
		memoryconnect.DataToolsDocumentSearchProcedure: {kind: kindCall, scope: "data.document_search"},
		memoryconnect.DataToolsDocumentReadProcedure:   {kind: kindCall, scope: "data.document_read"},
		memoryconnect.DataToolsSpaceSearchProcedure:    {kind: kindCall, scope: "data.space_search"},
	}, cfg)
}

// NewLandingHandler returns the app's landing capability handler for
// RunLanding, verifying run.land and run.transcript_grant call tokens.
func NewLandingHandler(landing agentsconnect.RunLandingHandler, cfg HandlerConfig, opts ...connect.HandlerOption) (http.Handler, error) {
	if landing == nil {
		return nil, errBadHandlerCfg
	}
	path, inner := agentsconnect.NewRunLandingHandler(landing, opts...)
	mux := http.NewServeMux()
	mux.Handle(path, inner)
	return buildHandler(mux, map[string]methodExpect{
		agentsconnect.RunLandingLandRunProcedure:            {kind: kindCall, scope: "run.land", actKind: "runtime"},
		agentsconnect.RunLandingGetTranscriptGrantProcedure: {kind: kindCall, scope: "run.transcript_grant", actKind: "runtime"},
	}, cfg)
}

// NewFilesHandler returns the app's files capability handler for FileAccess,
// accepting the skill or tool actors files.read and files.write allow.
func NewFilesHandler(files filesconnect.FileAccessHandler, cfg HandlerConfig, opts ...connect.HandlerOption) (http.Handler, error) {
	if files == nil {
		return nil, errBadHandlerCfg
	}
	path, inner := filesconnect.NewFileAccessHandler(files, opts...)
	mux := http.NewServeMux()
	mux.Handle(path, inner)
	return buildHandler(mux, map[string]methodExpect{
		filesconnect.FileAccessGetFileLinkProcedure:    {kind: kindCall, scope: "files.read"},
		filesconnect.FileAccessGetOutputGrantProcedure: {kind: kindCall, scope: "files.write"},
	}, cfg)
}

// NewJobsHandler returns the app's jobs capability handler for JobReports,
// verifying the run-less runtime-job-call+jwt token.
func NewJobsHandler(jobs filesconnect.JobReportsHandler, cfg HandlerConfig, opts ...connect.HandlerOption) (http.Handler, error) {
	if jobs == nil {
		return nil, errBadHandlerCfg
	}
	path, inner := filesconnect.NewJobReportsHandler(jobs, opts...)
	mux := http.NewServeMux()
	mux.Handle(path, inner)
	return buildHandler(mux, map[string]methodExpect{
		filesconnect.JobReportsReportJobResultProcedure: {kind: kindJobCall, scope: "jobs.report", actKind: "runtime"},
	}, cfg)
}

// NewConnectionsHandler returns the app's connections capability handler for
// ConnectReports, verifying the connect and sync call tokens its two methods
// carry.
func NewConnectionsHandler(reports connectionsconnect.ConnectReportsHandler, cfg HandlerConfig, opts ...connect.HandlerOption) (http.Handler, error) {
	if reports == nil {
		return nil, errBadHandlerCfg
	}
	path, inner := connectionsconnect.NewConnectReportsHandler(reports, opts...)
	mux := http.NewServeMux()
	mux.Handle(path, inner)
	return buildHandler(mux, map[string]methodExpect{
		connectionsconnect.ConnectReportsReportConnectCompletedProcedure: {kind: kindConnectCall, scope: "connect.report", actKind: "runtime"},
		connectionsconnect.ConnectReportsReportSecretOutdatedProcedure:   {kind: kindSyncCall, scope: "connections.report", actKind: "runtime"},
	}, cfg)
}

// NewRestoreHandler returns the app's restore capability handler for
// CommandLog, verifying the run-less runtime-sync-call+jwt token.
func NewRestoreHandler(log threadsconnect.CommandLogHandler, cfg HandlerConfig, opts ...connect.HandlerOption) (http.Handler, error) {
	if log == nil {
		return nil, errBadHandlerCfg
	}
	path, inner := threadsconnect.NewCommandLogHandler(log, opts...)
	mux := http.NewServeMux()
	mux.Handle(path, inner)
	return buildHandler(mux, map[string]methodExpect{
		threadsconnect.CommandLogListCommandsSinceProcedure: {kind: kindSyncCall, scope: "commands.sync", actKind: "runtime"},
	}, cfg)
}
