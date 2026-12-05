package main

// Clean-IP candidate sampling for the IP test (feature 1).
//
// Idea borrowed from Nikator Scanner's clean-IP generator (idea only,
// own implementation): instead of scanning Cloudflare ranges in order,
// sample a few random addresses from EVERY Cloudflare CIDR so the
// candidates are spread across subnets. A filtered subnet then cannot
// sink the whole list, and a small sample still covers the whole edge.
//
// The CIDR list is Cloudflare's official published IPv4 ranges
// (https://www.cloudflare.com/ips-v4), same source as data/cdn-ranges.txt.

import (
	"encoding/binary"
	"fmt"
	mrand "math/rand"
	"net"
	"time"
)

// cloudflareCIDRs is Cloudflare's official IPv4 range list.
var cloudflareCIDRs = []string{
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
}

// sampleCleanIPs returns n unique candidate IPs spread across the
// Cloudflare CIDRs: round-robin over the ranges (shuffled order),
// one random host address per range per round. seed != 0 makes the
// sample reproducible (same seed = same list); seed == 0 uses the
// current time.
func sampleCleanIPs(n int, seed int64) ([]string, error) {
	if n <= 0 {
		return nil, fmt.Errorf("clean-ips count must be positive, got %d", n)
	}
	if seed == 0 {
		seed = time.Now().UnixNano()
	}
	rng := mrand.New(mrand.NewSource(seed))

	type cidrRange struct {
		base  uint32
		hosts uint32 // usable host count (excludes network + broadcast)
	}
	ranges := make([]cidrRange, 0, len(cloudflareCIDRs))
	for _, c := range cloudflareCIDRs {
		_, ipnet, err := net.ParseCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("bad built-in CIDR %q: %w", c, err)
		}
		ip4 := ipnet.IP.To4()
		if ip4 == nil {
			continue
		}
		ones, bits := ipnet.Mask.Size()
		size := uint32(1) << uint(bits-ones)
		ranges = append(ranges, cidrRange{
			base:  binary.BigEndian.Uint32(ip4),
			hosts: size - 2,
		})
	}
	rng.Shuffle(len(ranges), func(i, j int) { ranges[i], ranges[j] = ranges[j], ranges[i] })

	seen := make(map[string]bool, n)
	out := make([]string, 0, n)
	// Bounded attempts: collisions get likelier as n grows, but the
	// ranges hold millions of addresses, so this never starves in
	// practice; the bound just guarantees termination.
	for attempts := 0; len(out) < n && attempts < n*50+1000; attempts++ {
		r := ranges[attempts%len(ranges)]
		offset := uint32(rng.Int63n(int64(r.hosts))) + 1 // skip network address
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, r.base+offset)
		s := ip.String()
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	if len(out) < n {
		return nil, fmt.Errorf("could only sample %d unique clean IPs (wanted %d)", len(out), n)
	}
	return out, nil
}
