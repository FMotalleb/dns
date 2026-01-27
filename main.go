// Application which greets you.
package main

import (
	"context"
	"sync"

	"github.com/golang-templates/seed/ipscan"
)

func main() {
	iters := make([]*ipscan.Iterator, 0)
	ranges := []string{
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
	for _, r := range ranges {
		it, _ := ipscan.NewIPv4CIDR(r)
		iters = append(iters, it)
	}
	// iterator1, _ := ipscan.NewIPv4CIDR("188.114.96.5/24")
	// iterator2, _ := ipscan.NewIPv4CIDR("103.31.4.0/22")
	// iterator3, _ := ipscan.NewIPv4CIDR("197.234.240.0/22")

	// iterator.Reset()
	dsl := []byte(`
# TCP reachability
# tcp.connect port=443 timeout=300ms

# TLS probe
#tls.connect port=443 sni=cp.cloudflare.com timeout=300ms
#tls.http.get header.host=cp.cloudflare.com path=/ expect.status=204

# HTTP probe
http.get port=80 header.host=cp.cloudflare.com timeout=500ms path=/ expect.status=204
`)

	vm, err := ipscan.New(dsl)
	if err != nil {
		panic(err)
	}

	wg := new(sync.WaitGroup)
	for _, i := range iters {
		wg.Go(func() {
			vm.Run(context.Background(), i.SeqSampled(0.01, 30), func(res ipscan.Result) {
				if res.Success {
					println("Probe SUCCESS:", res.IP.String())
				} else {
					println("Probe FAILED:", res.IP.String(), "->", res.Error.Error())
				}
			})
		})
	}
	wg.Wait()

}
