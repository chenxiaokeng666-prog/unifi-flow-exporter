// Command unifi-flow-exporter exports UniFi gateway traffic flows.
package main

import (
	"flag"
	"fmt"

	"github.com/faradayfan/unifi-flow-exporter/internal/version"
)

func main() {
	// The exporter itself is not built yet; for now every run prints the version.
	flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	fmt.Println("unifi-flow-exporter", version.String())
}
