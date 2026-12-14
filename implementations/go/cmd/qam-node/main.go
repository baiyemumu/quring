// Command qam-node is the QAM Go second-implementation node binary.
//
// NOT WIRED YET: internal/nodeapp now contains library-level chain,
// seed-pin, peer-sync, and real-TLS NODEID logic with tests, but this
// command still has no CLI/TOML loading, key store, miner, RPC, or
// wallet. It refuses to run rather than presenting a partial library
// as a complete node.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "qam-node: binary not wired yet (nodeapp library exists; no CLI/TOML, key store, miner, RPC, or wallet)")
	os.Exit(1)
}
