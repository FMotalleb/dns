package ipscan

import (
	"encoding/binary"
	"errors"
	"iter"
	"math/rand/v2"
	"net"
)

type Iterator struct {
	cur   uint32
	last  uint32
	mask  uint32
	ipbuf net.IP
}

// NewIPv4 creates a zero-allocation iterator for an IPv4 CIDR.
func NewIPv4CIDR(cidr string) (*Iterator, error) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}

	ip4 := ip.To4()
	if ip4 == nil {
		return nil, errors.New("not an IPv4 CIDR")
	}

	mask := binary.BigEndian.Uint32(ipnet.Mask)
	start := binary.BigEndian.Uint32(ip4) & mask
	end := start | ^mask

	it := &Iterator{
		cur:   start,
		last:  end,
		mask:  mask,
		ipbuf: make(net.IP, net.IPv4len),
	}

	return it, nil
}

// Next returns the next IP. The returned net.IP is reused.
func (it *Iterator) Next() (net.IP, bool) {
	if it.cur > it.last {
		return nil, false
	}

	binary.BigEndian.PutUint32(it.ipbuf, it.cur)
	it.cur++

	return it.ipbuf, true
}

// Reset resets the iterator to the first IP.
func (it *Iterator) Reset() {
	it.cur = it.first()
}

// Seq returns an iter.Seq for range-based iteration.
func (it *Iterator) Seq() iter.Seq[net.IP] {
	return func(yield func(net.IP) bool) {
		it.Reset()
		for {
			ip, ok := it.Next()
			if !ok {
				return
			}
			if !yield(ip) {
				return
			}
		}
	}
}

// SeqSampled returns an iter.Seq that yields IPs with a given probability [0.0, 1.0]
// and stops after 'limit' items have been yielded.
func (it *Iterator) SeqSampled(probability float64, limit int) iter.Seq[net.IP] {
	return func(yield func(net.IP) bool) {
		it.Reset()
		count := 0

		for {
			// 1. Check if we've reached the user-defined limit
			if limit > 0 && count >= limit {
				return
			}

			ip, ok := it.Next()
			if !ok {
				return
			}

			// 2. Probabilistic filter
			// rand.Float64() returns a value in [0.0, 1.0)
			if rand.Float64() >= probability {
				continue
			}

			// 3. Yield and check if the caller wants to stop early (e.g., a 'break')
			if !yield(ip) {
				return
			}

			count++
		}
	}
}
func (it *Iterator) first() uint32 {
	// last & mask = start of CIDR.
	// This is a fixed O(1) operation (~0.3ns).
	return it.last & it.mask
}
