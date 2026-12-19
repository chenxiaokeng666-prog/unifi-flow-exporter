// Command readme-table prints the option table that scripts/gen-readme-table.sh
// puts into README.md.
package main

import (
	"fmt"

	"github.com/faradayfan/unifi-flow-exporter/internal/config"
)

func main() {
	fmt.Print(config.MarkdownTable())
}
