package main

import "testing"

func TestReplyProbeQuerySetsADOnlyForProbe(t *testing.T) {
	probe := buildReplyProbeQuery(1232)
	if probe[3]&0x20 == 0 {
		t.Fatal("reply probe query must set AD")
	}
	if probe[2]&0x01 == 0 {
		t.Fatal("reply probe query must keep RD")
	}
	for _, q := range [][]byte{
		buildDNSQueryType(".", 48, true),
		buildDNSQueryType(".", 48, false),
		buildDNSQueryTypeEDNS(".", 48, true, 4096),
	} {
		if q[3]&0x20 != 0 {
			t.Fatal("ordinary DNS query must not set AD")
		}
	}
}
