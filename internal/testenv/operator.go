package testenv

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nkeys"
)

// OperatorNATS is an in-process JetStream server in operator (JWT) mode, the
// shape production uses: a CORE account and a SKILLS account, each with one
// user whose credentials file is written for the test.
type OperatorNATS struct {
	URL string
	// CoreCreds is a user in the CORE account; SkillsCreds the user of the
	// SKILLS account.
	CoreCreds   string
	SkillsCreds string
}

// NATSOperator starts an operator-mode server private to t.
func NATSOperator(t *testing.T) *OperatorNATS {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("testenv: operator nats: %v", err)
		}
	}
	operatorKP, err := nkeys.CreateOperator()
	must(err)
	operatorPub, err := operatorKP.PublicKey()
	must(err)

	resolver := &server.MemAccResolver{}
	account := func(name string, jetStream bool) nkeys.KeyPair {
		t.Helper()
		kp, err := nkeys.CreateAccount()
		must(err)
		pub, err := kp.PublicKey()
		must(err)
		claims := jwt.NewAccountClaims(pub)
		claims.Name = name
		if jetStream {
			claims.Limits.JetStreamLimits = jwt.JetStreamLimits{DiskStorage: 1 << 30, Streams: -1, Consumer: -1}
		}
		token, err := claims.Encode(operatorKP)
		must(err)
		must(resolver.Store(pub, token))
		return kp
	}
	sysKP := account("SYS", false)
	sysPub, err := sysKP.PublicKey()
	must(err)
	coreKP := account("CORE", true)
	skillsKP := account("SKILLS", true)

	operator := jwt.NewOperatorClaims(operatorPub)
	operator.Name = "test-operator"
	operator.SystemAccount = sysPub
	if _, err := operator.Encode(operatorKP); err != nil {
		t.Fatalf("testenv: operator jwt: %v", err)
	}

	dir := t.TempDir()
	user := func(accountKP nkeys.KeyPair, name string) string {
		t.Helper()
		kp, err := nkeys.CreateUser()
		must(err)
		pub, err := kp.PublicKey()
		must(err)
		claims := jwt.NewUserClaims(pub)
		claims.Name = name
		token, err := claims.Encode(accountKP)
		must(err)
		seed, err := kp.Seed()
		must(err)
		creds, err := jwt.FormatUserConfig(token, seed)
		must(err)
		path := filepath.Join(dir, name+".creds")
		must(os.WriteFile(path, creds, 0o600))
		return path
	}

	srv := startServer(t, &server.Options{
		Host:             "127.0.0.1",
		Port:             -1,
		JetStream:        true,
		StoreDir:         t.TempDir(),
		NoLog:            true,
		NoSigs:           true,
		TrustedOperators: []*jwt.OperatorClaims{operator},
		SystemAccount:    sysPub,
		AccountResolver:  resolver,
	})
	return &OperatorNATS{
		URL:         srv.ClientURL(),
		CoreCreds:   user(coreKP, "runtime"),
		SkillsCreds: user(skillsKP, "runtime-skills"),
	}
}
