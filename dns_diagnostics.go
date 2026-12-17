package main

import "sort"

const maxDiagnosticIPs = 8

// diagnosticIPs bounds IP lists put into Detail for hijacked verdicts,
// so a false positive can be diagnosed from the saved results.
func diagnosticIPs(ips []string) []string {
	ips = dedupStrings(append([]string(nil), ips...))
	sort.Strings(ips)
	if len(ips) > maxDiagnosticIPs {
		ips = ips[:maxDiagnosticIPs]
	}
	return ips
}
