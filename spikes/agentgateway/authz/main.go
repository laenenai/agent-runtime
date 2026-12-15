// Command authz is an Envoy external authorization (ext_authz) v3 gRPC
// server used by the agentgateway spike.
//
// It logs every CheckRequest as one JSON object per line, parses the forwarded
// MCP JSON-RPC body, and denies tools/call requests for the "delete_all" tool.
// The log deliberately excludes the Authorization header and the raw bearer
// token; it records JWT claims from ext_authz filter metadata instead.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	deniedTool = "delete_all"
	logPath    = "/out/authz.log"

	// metadataKey is what config.yaml sets under extAuthz.protocol.grpc.metadata.
	metadataKey = "dev.agentgateway.jwt"
	// jwtAuthnMetadataKey is the default Envoy-compatible metadata agentgateway
	// attaches after validating a JWT.
	jwtAuthnMetadataKey = "envoy.filters.http.jwt_authn"
)

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	} `json:"params"`
}

type logEntry struct {
	Time       string          `json:"time"`
	HTTPMethod string          `json:"http_method"`
	Path       string          `json:"path"`
	RPCMethod  string          `json:"rpc_method,omitempty"`
	Tool       string          `json:"tool,omitempty"`
	Arguments  json.RawMessage `json:"arguments,omitempty"`
	Body       string          `json:"body,omitempty"`
	JWTClaims  map[string]any  `json:"jwt_claims,omitempty"`
	Decision   string          `json:"decision"`
	Reason     string          `json:"reason,omitempty"`
}

type server struct {
	authv3.UnimplementedAuthorizationServer
	logger *slog.Logger
	mu     sync.Mutex
	log    *os.File
}

func main() {
	if err := run(); err != nil {
		slog.Error("authz server failed", "err", err)
		os.Exit(1)
	}
}

func run() error {
	addr := os.Getenv("AUTHZ_ADDR")
	if addr == "" {
		addr = ":9000"
	}

	if err := os.MkdirAll(filepath.Dir(logPath), 0o750); err != nil {
		return fmt.Errorf("create authz log directory: %w", err)
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open authz log: %w", err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			slog.Error("close authz log", "err", err)
		}
	}()

	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	srv := &server{logger: logger, log: f}

	lis, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", addr, err)
	}
	grpcSrv := grpc.NewServer()
	authv3.RegisterAuthorizationServer(grpcSrv, srv)

	logger.Info("ext_authz server listening", "addr", addr, "log", logPath)
	if err := grpcSrv.Serve(lis); err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	return nil
}

func (s *server) Check(_ context.Context, req *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	entry, deny, reason := inspect(req)
	entry.Time = time.Now().UTC().Format(time.RFC3339Nano)
	if deny {
		entry.Decision = "deny"
		entry.Reason = reason
	} else {
		entry.Decision = "allow"
	}
	s.writeEntry(entry)

	if deny {
		return &authv3.CheckResponse{
			Status: &status.Status{Code: int32(codes.PermissionDenied)},
			HttpResponse: &authv3.CheckResponse_DeniedResponse{
				DeniedResponse: &authv3.DeniedHttpResponse{
					Status: &typev3.HttpStatus{Code: typev3.StatusCode_Forbidden},
					Body:   fmt.Sprintf("spike ext_authz denied %s", reason),
				},
			},
		}, nil
	}
	return &authv3.CheckResponse{
		Status: &status.Status{Code: int32(codes.OK)},
	}, nil
}

// inspect builds the log entry and the decision from a CheckRequest. The MCP
// tool name and arguments arrive in the raw HTTP body when
// extAuthz.includeRequestBody is configured.
func inspect(req *authv3.CheckRequest) (logEntry, bool, string) {
	var entry logEntry
	attrs := req.GetAttributes()
	if attrs != nil {
		if httpReq := attrs.GetRequest().GetHttp(); httpReq != nil {
			entry.HTTPMethod = httpReq.GetMethod()
			entry.Path = httpReq.GetPath()
			entry.Body = httpReq.GetBody()
		}
		entry.JWTClaims = jwtClaims(attrs.GetMetadataContext().GetFilterMetadata())
	}

	if entry.Body == "" {
		return entry, false, ""
	}

	var rpc rpcRequest
	if err := json.Unmarshal([]byte(entry.Body), &rpc); err != nil {
		// Not a JSON-RPC body (for example the SSE GET): the HTTP layer can
		// still authorize it, so do not fail the request on parse errors.
		return entry, false, ""
	}
	entry.RPCMethod = rpc.Method
	entry.Tool = rpc.Params.Name
	entry.Arguments = rpc.Params.Arguments

	if rpc.Method == "tools/call" && rpc.Params.Name == deniedTool {
		return entry, true, "tool " + deniedTool
	}
	return entry, false, ""
}

func jwtClaims(filterMetadata map[string]*structpb.Struct) map[string]any {
	if len(filterMetadata) == 0 {
		return nil
	}
	if md := filterMetadata[metadataKey]; md != nil {
		if claims, ok := md.AsMap()["claims"].(map[string]any); ok {
			return claims
		}
	}
	if md := filterMetadata[jwtAuthnMetadataKey]; md != nil {
		if payload, ok := md.AsMap()["jwt_payload"].(map[string]any); ok {
			return payload
		}
	}
	return nil
}

func (s *server) writeEntry(entry logEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := json.NewEncoder(s.log).Encode(entry); err != nil {
		s.logger.Error("write authz log", "err", err)
	}
}
