package microsandbox

import "testing"

func TestJobRlimitToRlimitPreservesValues(t *testing.T) {
	got := (JobRlimit{Resource: "nofile", Soft: 64, Hard: 128}).ToRlimit()
	if got.Resource != RlimitNofile || got.Soft != 64 || got.Hard != 128 {
		t.Fatalf("got %#v", got)
	}
}

func TestValidateRlimitsRejectsUnknownResource(t *testing.T) {
	err := validateRlimits([]Rlimit{{Resource: "bogus", Soft: 1, Hard: 2}})
	if !IsKind(err, ErrInvalidConfig) {
		t.Fatalf("err = %v, want ErrInvalidConfig", err)
	}
}

func TestValidateRlimitsRejectsInvertedRange(t *testing.T) {
	err := validateRlimits([]Rlimit{{Resource: RlimitNofile, Soft: 2, Hard: 1}})
	if !IsKind(err, ErrInvalidConfig) {
		t.Fatalf("err = %v, want ErrInvalidConfig", err)
	}
}
