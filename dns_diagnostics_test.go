package main

import (
	"reflect"
	"testing"
)

func TestDiagnosticIPsSortDedupAndCap(t *testing.T) {
	got := diagnosticIPs([]string{"z", "b", "a", "b", "c", "d", "e", "f", "g", "h", "i"})
	want := []string{"a", "b", "c", "d", "e", "f", "g", "h"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("diagnosticIPs() = %v, want %v", got, want)
	}
}
