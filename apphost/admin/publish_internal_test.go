package admin

import (
	"bytes"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/laenenai/agent-runtime/sdk/go/core/skillhash"
)

func TestIndexedSkillMDLinear(t *testing.T) {
	prefix := bytes.Repeat([]byte("a"), maxIndexedSkillMDBytes/2)
	data := bytes.Repeat([]byte("b"), maxIndexedSkillMDBytes)
	copy(data, prefix)
	data[len(prefix)] = 0xff
	result := make(chan string, 1)
	go func() {
		result <- indexedSkillMD([]skillhash.File{{Path: "SKILL.md", Data: data}})
	}()
	timer := time.NewTimer(100 * time.Millisecond)
	defer timer.Stop()
	select {
	case got := <-result:
		if got != string(prefix) {
			t.Fatalf("valid prefix length = %d, want %d", len(got), len(prefix))
		}
	case <-timer.C:
		t.Fatal("trimming an embedded invalid byte did not complete in linear time")
	}
}

func TestIndexedSkillMDUTF8Boundaries(t *testing.T) {
	t.Run("split rune at cap", func(t *testing.T) {
		data := append(bytes.Repeat([]byte("a"), maxIndexedSkillMDBytes-1), []byte("€")...)
		got := indexedSkillMD([]skillhash.File{{Path: "SKILL.md", Data: data}})
		if len(got) != maxIndexedSkillMDBytes-1 || !utf8.ValidString(got) {
			t.Fatalf("split-rune result length = %d and valid = %v", len(got), utf8.ValidString(got))
		}
	})
	t.Run("embedded invalid byte", func(t *testing.T) {
		got := indexedSkillMD([]skillhash.File{{Path: "SKILL.md", Data: []byte("valid\xffsuffix")}})
		if got != "valid" {
			t.Fatalf("invalid-byte result = %q, want valid prefix", got)
		}
	})
}
