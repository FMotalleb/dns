package ipscan_test

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/golang-templates/seed/ipscan"
)

var testCIDRs = []string{ // Cloudflare ip ranges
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

func cidrRange(cidr string) (start, end uint32) {
	ip, ipnet, _ := net.ParseCIDR(cidr)
	mask := binary.BigEndian.Uint32(ipnet.Mask)
	base := binary.BigEndian.Uint32(ip.To4())
	start = base & mask
	end = start | ^mask
	return
}

func TestIteratorNext(t *testing.T) {
	for _, cidr := range testCIDRs {
		it, err := ipscan.NewIPv4CIDR(cidr)
		if err != nil {
			t.Fatalf("parse %s: %v", cidr, err)
		}

		start, end := cidrRange(cidr)

		var first, last uint32
		count := 0

		for {
			ip, ok := it.Next()
			if !ok {
				break
			}
			v := binary.BigEndian.Uint32(ip)
			if count == 0 {
				first = v
			}
			last = v
			count++
		}

		if first != start {
			t.Fatalf("%s first ip mismatch: got %v want %v", cidr, first, start)
		}
		if last != end {
			t.Fatalf("%s last ip mismatch: got %v want %v", cidr, last, end)
		}

		expected := int(end-start) + 1
		if count != expected {
			t.Fatalf("%s count mismatch: got %d want %d", cidr, count, expected)
		}
	}
}

func TestIteratorSeq(t *testing.T) {
	for _, cidr := range testCIDRs {
		it, err := ipscan.NewIPv4CIDR(cidr)
		if err != nil {
			t.Fatalf("parse %s: %v", cidr, err)
		}

		start, end := cidrRange(cidr)

		var first, last uint32
		count := 0

		for ip := range it.Seq() {
			v := binary.BigEndian.Uint32(ip)
			if count == 0 {
				first = v
			}
			last = v
			count++
		}

		if first != start {
			t.Fatalf("%s first ip mismatch (seq): got %v want %v", cidr, first, start)
		}
		if last != end {
			t.Fatalf("%s last ip mismatch (seq): got %v want %v", cidr, last, end)
		}

		expected := int(end-start) + 1
		if count != expected {
			t.Fatalf("%s count mismatch (seq): got %d want %d", cidr, count, expected)
		}
	}
}
func BenchmarkNext(b *testing.B) {
	for _, cidr := range testCIDRs {
		b.Run(cidr, func(b *testing.B) {
			it, _ := ipscan.NewIPv4CIDR(cidr)
			b.ResetTimer()

			for i := 0; i < b.N; i++ {
				it.Reset()
				for {
					_, ok := it.Next()
					if !ok {
						break
					}
				}
			}
		})
	}
}

func BenchmarkSeq(b *testing.B) {
	for _, cidr := range testCIDRs {
		b.Run(cidr, func(b *testing.B) {
			it, _ := ipscan.NewIPv4CIDR(cidr)
			seq := it.Seq()
			b.ResetTimer()

			for i := 0; i < b.N; i++ {
				for el := range seq {
					_ = el
				}
			}
		})
	}
}
