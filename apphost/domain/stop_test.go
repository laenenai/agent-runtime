package domain_test

import (
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/apphost/domain"
)

func TestStopInEffect(t *testing.T) {
	decided := time.Date(2026, 12, 27, 1, 2, 3, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		action   domain.StopAction
		duration time.Duration
		at       time.Time
		want     bool
	}{
		{name: "stop exact end", action: domain.ActionStop, duration: time.Minute, at: decided.Add(time.Minute), want: false},
		{name: "stop before end", action: domain.ActionStop, duration: time.Minute, at: decided.Add(time.Minute - time.Nanosecond), want: true},
		{name: "indefinite", action: domain.ActionStop, at: decided.Add(365 * 24 * time.Hour), want: true},
		{name: "resume", action: domain.ActionResume, at: decided, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stop := domain.Stop{Action: tc.action, Decided: decided, Duration: tc.duration}
			if got := stop.InEffect(tc.at); got != tc.want {
				t.Errorf("InEffect(%s) = %v, want %v", tc.at, got, tc.want)
			}
		})
	}
}

func TestStopCovers(t *testing.T) {
	name := domain.QualifiedName("org/x")
	hash := domain.SkillHash("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	for _, tc := range []struct {
		name   string
		target domain.StopTarget
		hash   domain.SkillHash
		space  string
		want   bool
	}{
		{name: "name every hash", target: domain.StopTarget{Name: name}, hash: hash, want: true},
		{name: "hash match", target: domain.StopTarget{Name: name, Hash: hash}, hash: hash, want: true},
		{name: "hash mismatch", target: domain.StopTarget{Name: name, Hash: hash}, hash: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", want: false},
		{name: "space match", target: domain.StopTarget{Name: name, Space: "spc_A"}, space: "spc_A", want: true},
		{name: "space mismatch", target: domain.StopTarget{Name: name, Space: "spc_A"}, space: "spc_B", want: false},
		{name: "space absent", target: domain.StopTarget{Name: name, Space: "spc_A"}, hash: hash, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stop := domain.Stop{Target: tc.target}
			checkHash := tc.hash
			if checkHash == "" && tc.name != "space absent" {
				checkHash = hash
			}
			if got := stop.Covers(name, checkHash, tc.space); got != tc.want {
				t.Errorf("Covers() = %v, want %v", got, tc.want)
			}
		})
	}
}
