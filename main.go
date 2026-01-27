// Application which greets you.
package main

import (
	"context"
	"fmt"

	"github.com/golang-templates/seed/ipscan"
)

func main() {
	iterator, _ := ipscan.NewIPv4CIDR("188.114.96.5/30")
	for i := range iterator.Seq() {
		fmt.Println(i)
	}
	iterator.Reset()
	dsl := []byte(`
# TCP reachability
# tcp.connect port=443 timeout=300ms

# TLS probe
tls.connect port=443 sni=cp.cloudflare.com timeout=300ms
tls.http.get header.host=cp.cloudflare.com path=/ expect.status=204

# HTTP probe
# http.get port=80 header.host=cp.cloudflare.com timeout=300ms path=/ expect.status=204
`)

	vm, err := ipscan.New(dsl)
	if err != nil {
		panic(err)
	}

	vm.Run(context.Background(), iterator, func(res ipscan.Result) {
		if res.Success {
			println("Probe SUCCESS:", res.IP.String())
		} else {
			println("Probe FAILED:", res.IP.String(), "->", res.Error.Error())
		}
	})

}
