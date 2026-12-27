// Command mimefence scans one .eml file and prints a structured verdict.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/TouchFlows/mimefence/internal/inspect"
	"github.com/TouchFlows/mimefence/internal/message"
)

const usage = "usage: mimefence scan <file.eml>"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 || args[0] != "scan" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	path := args[1]
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: %v\n", err)
		return 2
	}
	msg, err := message.Parse(data)
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: %s: %v\n", path, err)
		return 2
	}
	v := inspect.Scan(msg)
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(stderr, "mimefence: write verdict: %v\n", err)
		return 2
	}
	return 0
}
