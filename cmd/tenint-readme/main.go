package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

const begin = "<!-- tenint-agent-source:start -->\n"
const end = "<!-- tenint-agent-source:end -->"

func main() {
	check := flag.Bool("check", false, "verify the README example matches examples/agent/main.go")
	flag.Parse()
	readme, err := os.ReadFile("README.md")
	if err != nil {
		fail(err)
	}
	source, err := os.ReadFile("examples/agent/main.go")
	if err != nil {
		fail(err)
	}
	text := strings.ReplaceAll(string(readme), "\r\n", "\n")
	code := strings.ReplaceAll(string(source), "\r\n", "\n")
	start := strings.Index(text, begin)
	finish := strings.Index(text, end)
	if start < 0 || finish < start || strings.Count(text, begin) != 1 || strings.Count(text, end) != 1 {
		fail(fmt.Errorf("README source markers are missing or duplicated"))
	}
	start += len(begin)
	expected := text[:start] + "```go\n" + strings.TrimRight(code, "\n") + "\n```\n" + text[finish:]
	if *check {
		if text != expected {
			fail(fmt.Errorf("README agent example differs from examples/agent/main.go"))
		}
		return
	}
	if err := os.WriteFile("README.md", []byte(expected), 0644); err != nil {
		fail(err)
	}
}

func fail(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
