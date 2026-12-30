package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
	"strings"

	deploymeta "github.com/TouchFlows/mimefence"
)

const versionUsage = "usage: mimefence version [--json]"

// Build metadata can be set with -ldflags "-X main.buildVersion=...".
var (
	buildVersion      = "dev"
	buildCommit       = "unknown"
	buildDate         = "unknown"
	readBuildInfo     = debug.ReadBuildInfo
	deployVersionJSON = deploymeta.DeployVersionJSON
)

type versionInfo struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildDate string `json:"build_date"`
	GoVersion string `json:"go_version"`
}

// shortCommit returns the 12-character commit form used by release builds.
func shortCommit(commit string) string {
	commit = strings.TrimSpace(commit)
	if len(commit) > 12 {
		return commit[:12]
	}
	return commit
}

// deployCommit reads the commit from the deploy tool's .deploy-version.json.
func deployCommit(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var meta struct {
		Commit string `json:"commit"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return ""
	}
	return shortCommit(meta.Commit)
}

// vcsCommit returns the commit Go stamps for a build from a git checkout.
func vcsCommit(bi *debug.BuildInfo) string {
	if bi == nil {
		return ""
	}
	for _, setting := range bi.Settings {
		if setting.Key == "vcs.revision" {
			return shortCommit(setting.Value)
		}
	}
	return ""
}

func unknown(value string) bool {
	return value == "" || value == "unknown"
}

// resolveVersionInfo fills an unset commit from the deploy release file, then
// from Go VCS build info. Explicit -ldflags values win.
func resolveVersionInfo(bi *debug.BuildInfo, deployJSON []byte) versionInfo {
	info := versionInfo{
		Version:   buildVersion,
		Commit:    buildCommit,
		BuildDate: buildDate,
		GoVersion: runtime.Version(),
	}
	if unknown(info.Commit) {
		info.Commit = deployCommit(deployJSON)
	}
	if unknown(info.Commit) {
		info.Commit = vcsCommit(bi)
	}
	if info.Commit == "" {
		info.Commit = "unknown"
	}
	return info
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonFlag := fs.Bool("json", false, "print version information as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, versionUsage)
		return 2
	}
	bi, _ := readBuildInfo()
	info := resolveVersionInfo(bi, deployVersionJSON)
	if *jsonFlag {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(info); err != nil {
			fmt.Fprintf(stderr, "mimefence: version: %v\n", err)
			return 1
		}
		return 0
	}
	fmt.Fprintf(stdout, "mimefence %s (commit %s, built %s, %s)\n", info.Version, info.Commit, info.BuildDate, info.GoVersion)
	return 0
}
