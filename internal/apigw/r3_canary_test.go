package apigw_test

import (
	"testing"
)

// TestR3LogCorrelationPairs (Kin review 8): a log line that names a run must
// carry that run's own mjti as correlation_id; another run's mjti is a
// mismatch even though it belongs to the scenario.
func TestR3LogCorrelationPairs(t *testing.T) {
	t.Parallel()
	runs := map[string]string{"run_a": "mjti_a", "run_b": "mjti_b"}
	good := `{"msg":"run started","run":"run_a","correlation_id":"mjti_a"}` + "\n" +
		`{"msg":"gateway","correlation_id":"mjti_b"}` + "\n" +
		`{"msg":"no ids"}`
	if got, paired := r3LogCorrelationProblems(good, runs); len(got) != 0 || paired != 1 {
		t.Errorf("matching pairs reported %v (paired %d), want none (paired 1)", got, paired)
	}
	swapped := `{"msg":"run started","run":"run_a","correlation_id":"mjti_b"}`
	if got, _ := r3LogCorrelationProblems(swapped, runs); len(got) != 1 {
		t.Errorf("run_a with run_b's mjti reported %v, want one problem", got)
	}
	missing := `{"msg":"run step started","run":"run_a"}`
	if got, _ := r3LogCorrelationProblems(missing, runs); len(got) != 1 {
		t.Errorf("a run_a line without correlation_id reported %v, want one problem", got)
	}
	stranger := `{"msg":"gateway","correlation_id":"mjti_other"}`
	if got, _ := r3LogCorrelationProblems(stranger, runs); len(got) != 1 {
		t.Errorf("an mjti outside the scenario reported %v, want one problem", got)
	}
}
