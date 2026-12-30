package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TouchFlows/mimefence/internal/config"
)

const checkUsage = "usage: mimefence check [--config path]"

// runCheck validates configuration, files and block rule IDs without opening a
// socket or starting the Milter.
func runCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to JSON config file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, checkUsage)
		return 2
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "mimefence: check: %v\n", err)
		return 1
	}
	problems := append([]string{}, cfg.Warnings...)
	problems = append(problems, checkConfigFiles(cfg)...)
	if err := checkClassifier(cfg); err != nil {
		problems = append(problems, err.Error())
	}
	if len(problems) > 0 {
		for _, problem := range problems {
			fmt.Fprintf(stderr, "mimefence: check: %s\n", problem)
		}
		return 1
	}
	fmt.Fprintln(stdout, "OK: config, files and rule IDs are valid")
	return 0
}

func checkConfigFiles(cfg config.Config) []string {
	var problems []string
	problems = append(problems, checkDirectory("socket directory", filepath.Dir(cfg.Milter.Socket))...)
	if info, err := os.Lstat(cfg.Milter.Socket); err == nil && info.Mode()&os.ModeSocket == 0 {
		problems = append(problems, fmt.Sprintf("milter socket path %q exists and is not a socket", cfg.Milter.Socket))
	}
	if cfg.Milter.AuditLog != "" {
		problems = append(problems, checkDirectory("audit log directory", filepath.Dir(cfg.Milter.AuditLog))...)
		if info, err := os.Stat(cfg.Milter.AuditLog); err == nil && info.IsDir() {
			problems = append(problems, fmt.Sprintf("audit log path %q is a directory", cfg.Milter.AuditLog))
		}
	}
	if cfg.Classifier.Backend == "onnx" {
		problems = append(problems, checkReadableFile("classifier model", cfg.Classifier.Model)...)
		problems = append(problems, checkReadableFile("classifier tokenizer", cfg.Classifier.Tokenizer)...)
	}
	return problems
}

func checkDirectory(label, path string) []string {
	info, err := os.Stat(path)
	if err != nil {
		return []string{fmt.Sprintf("%s %q: %v", label, path, err)}
	}
	if !info.IsDir() {
		return []string{fmt.Sprintf("%s %q is not a directory", label, path)}
	}
	return nil
}

func checkReadableFile(label, path string) []string {
	path = strings.TrimSpace(path)
	if path == "" {
		return []string{fmt.Sprintf("%s path must not be empty", label)}
	}
	info, err := os.Stat(path)
	if err != nil {
		return []string{fmt.Sprintf("%s %q: %v", label, path, err)}
	}
	if info.IsDir() {
		return []string{fmt.Sprintf("%s %q is a directory", label, path)}
	}
	f, err := os.Open(path)
	if err != nil {
		return []string{fmt.Sprintf("%s %q is not readable: %v", label, path, err)}
	}
	_ = f.Close()
	return nil
}

func checkClassifier(cfg config.Config) error {
	switch cfg.Classifier.Backend {
	case "", "off":
		return nil
	case "onnx":
	default:
		return fmt.Errorf("unknown classifier backend %q", cfg.Classifier.Backend)
	}
	timeout, err := time.ParseDuration(cfg.Classifier.Timeout)
	if err != nil {
		return fmt.Errorf("classifier timeout: %w", err)
	}
	totalTimeout, err := time.ParseDuration(cfg.Classifier.TotalTimeout)
	if err != nil {
		return fmt.Errorf("classifier total_timeout: %w", err)
	}
	_, closer, err := newClassifier(cfg.Classifier.Backend, cfg.Classifier.Model, cfg.Classifier.Tokenizer, cfg.Classifier.Threads, timeout, totalTimeout, true)
	if err != nil {
		return err
	}
	if closer != nil {
		return closer.Close()
	}
	return nil
}
