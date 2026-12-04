// dnsx.go — outage-scanner v6, P1-DNS + P2-IPv6.
//
// New code lives ONLY in this file (plus dnsx_test.go). main.go is NOT
// edited here: the three small patches this file needs in main.go
// (dnsVerdict blockpage, menuResolverSweep dns2, loadIPList IPv6 +
// checkDNSDeep tcp53 wiring) are returned as exact patch text to the
// coordinator, who applies them.
//
// Hard constraint kept: UDP is used ONLY for the existing DNS query on
// UDP/53 (feature 2). Nothing in this file adds a UDP scan, a UDP test
// mode, QUIC, or a new menu item. checkTCP53 below is a plain TCP dial
// to port 53, an optional part of the SAME DNS sweep — not a feature.

package main

import (
	"fmt"
	"net"
	"strings"
	"time"
)

// privateNets are the address ranges that can never be a real public
// answer for a public domain: RFC 1918, loopback, link-local, and the
// IPv6 equivalents. A resolver answering with one of these is serving a
// blockpage / captive-portal page, not the site.
var privateNets []*net.IPNet

// filterPageNets are the well-known Iranian filter blockpage ranges.
// 10.10.34.0/23 already contains 10.10.34.0/24; both are listed because
// the /24 is the range most often cited and the /23 is its real extent
// (10.10.34.0–10.10.35.255). They sit inside 10/8, so they are also
// covered by privateNets — they are named separately so the verdict
// code (and the tests) can tell a filter page from a generic private IP.
var filterPageNets []*net.IPNet

// cgnatNet is the CGNAT shared-address range (RFC 6598). It is kept
// separate from privateNets because net.IP.IsPrivate does not cover it
// in this Go version, and only the Detail label needs it.
var cgnatNet *net.IPNet

func init() {
	_, cgnatNet, _ = net.ParseCIDR("100.64.0.0/10")
	for _, cidr := range []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"::1/128",
		"fc00::/7",
		"fe80::/10",
	} {
		_, n, err := net.ParseCIDR(cidr)
		if err == nil {
			privateNets = append(privateNets, n)
		}
	}
	for _, cidr := range []string{
		"10.10.34.0/24",
		"10.10.34.0/23",
	} {
		_, n, err := net.ParseCIDR(cidr)
		if err == nil {
			filterPageNets = append(filterPageNets, n)
		}
	}
}

// ipInNets reports whether ip (already parsed) falls in any of nets.
// IPv4-mapped IPv6 addresses are normalised with To4 first so a v4
// range matches them.
func ipInNets(ip net.IP, nets []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// isBlockpageAnswer reports whether any answer IP is a blockpage IP:
// a private address, or an address inside the known filter-page ranges.
// A public IP (8.8.8.8, 1.1.1.1, ...) is never a blockpage.
func isBlockpageAnswer(answers []string) bool {
	for _, s := range answers {
		ip := net.ParseIP(strings.TrimSpace(s))
		if ip == nil {
			continue
		}
		if ipInNets(ip, privateNets) || ipInNets(ip, filterPageNets) {
			return true
		}
	}
	return false
}

// isFilterRangeAnswer reports whether any answer IP is inside the KNOWN
// Iranian filter blockpage range (10.10.34.0/23) only — not every private
// IP. dnsVerdict uses this narrow rule: the existing test pins 10.0.0.1
// as "hijacked", so a blanket private-IP rule would break it. The broad
// helper above (isBlockpageAnswer) stays for the blockpageVerdict helper
// and its tests.
func isFilterRangeAnswer(answers []string) bool {
	for _, s := range answers {
		ip := net.ParseIP(strings.TrimSpace(s))
		if ip == nil {
			continue
		}
		if ipInNets(ip, filterPageNets) {
			return true
		}
	}
	return false
}

// isPrivateAnswer reports whether any answer IP is a private/reserved
// address: RFC 1918, loopback, link-local, 0.0.0.0, CGNAT 100.64/10.
// It is used ONLY as a "private-answer" label in Detail when the
// verdict stays "hijacked" — it never changes a verdict. The filter
// range 10.10.34.0/23 already gets "blockpage" in dnsVerdict, so the
// label only ever appears next to "hijacked".
// NOTE: net.IP.IsPrivate does not cover CGNAT 100.64/10 in this Go
// version, so that range is checked explicitly below.
func isPrivateAnswer(answers []string) bool {
	for _, s := range answers {
		ip := net.ParseIP(strings.TrimSpace(s))
		if ip == nil {
			continue
		}
		if ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsPrivate() {
			return true
		}
		if ipInNets(ip, privateNets) || ipInNets(ip, []*net.IPNet{cgnatNet}) {
			return true
		}
	}
	return false
}

// blockpageVerdict judges one DNS reply: if any of its A/AAAA answers
// is a blockpage IP, the verdict is "blockpage" and open is true — the
// resolver answered, but with a filter page instead of the real address.
// Otherwise it returns ("", false): not a blockpage, judge it normally.
// The control set is not needed here: a private/filter IP can never be
// the real answer for a public domain, whatever the control says.
func blockpageVerdict(rep dnsReply, control controlSet) (string, bool) {
	_ = control // unused by design; see above
	answers := append(append([]string{}, rep.a...), rep.aaaa...)
	if isBlockpageAnswer(answers) {
		return "blockpage", true
	}
	return "", false
}

// checkTCP53 dials ip:53 over TCP once and reports whether it connects.
// Optional part of the SAME DNS sweep (feature 2): a resolver that
// answers DNS over UDP but refuses TCP/53 behaves differently under
// filtering, and TCP/53 reachability is worth one dial. No UDP here.
func checkTCP53(ip string, timeout time.Duration) bool {
	return checkTCP53Port(ip, 53, timeout)
}

// checkTCP53Port is checkTCP53 with an explicit port, so tests can use
// a loopback listener on an ephemeral port (port 53 needs privileges
// and is not bindable in the sandbox). Production callers use
// checkTCP53, which always dials 53.
func checkTCP53Port(ip string, port int, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, fmt.Sprint(port)), timeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// parseIPListLine parses one line of a target-list file the way
// loadIPList does: trim, skip blank/comment lines, take the first field
// ("1.2.3.4  # comment"), and accept any address net.ParseIP accepts —
// IPv4 AND IPv6. It returns the normalised address and true, or ("",
// false) for a line loadIPList would skip or count as bad.
//
// This is the helper the IPv6-list tests use. loadIPList itself (in
// main.go) needs the coordinator's patch — drop its `ip.To4() == nil`
// check — to behave the same way; until then this helper is the
// reference implementation of the patched behaviour.
func parseIPListLine(line string) (string, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", false
	}
	if fields := strings.Fields(line); len(fields) > 0 {
		line = fields[0]
	}
	ip := net.ParseIP(line)
	if ip == nil {
		return "", false
	}
	return ip.String(), true
}
