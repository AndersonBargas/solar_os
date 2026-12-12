package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type doctorCheck struct {
	Name    string `json:"name"`
	OK      bool   `json:"ok"`
	Detail  string `json:"detail,omitempty"`
	Command string `json:"command,omitempty"`
}

func cmdDoctor(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("solar doctor", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	jsonOut := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var checks []doctorCheck
	commands := []struct {
		name string
		path string
		args []string
	}{
		{"gh", ghBinary(), []string{"--version"}},
		{"pio", pioBinary("."), []string{"--version"}},
		{"git", "git", []string{"--version"}},
		{"go", "go", []string{"version"}},
		{"openssl", "openssl", []string{"version"}},
		{"python3", "python3", []string{"--version"}},
	}
	for _, item := range commands {
		path, ok := lookPath(item.path)
		check := doctorCheck{Name: item.name, OK: ok, Command: path}
		if ok {
			out, err := commandOutput(ctx, path, item.args...)
			if err == nil {
				check.Detail = firstLine(out)
			} else {
				check.Detail = err.Error()
			}
		}
		checks = append(checks, check)
	}

	gh, hasGh := lookPath(ghBinary())
	if hasGh {
		out, err := commandOutput(ctx, gh, "auth", "status")
		check := doctorCheck{Name: "gh auth", Command: gh}
		if err == nil {
			check.OK = true
			check.Detail = firstLine(out)
		} else {
			check.Detail = strings.TrimSpace(strings.Split(err.Error(), "\n")[0])
		}
		checks = append(checks, check)
	}

	ports, _ := filepath.Glob("/dev/cu.*")
	checks = append(checks, doctorCheck{
		Name:   "serial ports",
		OK:     len(ports) > 0,
		Detail: strings.Join(ports, ", "),
	})

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(checks)
	}
	for _, check := range checks {
		status := "FAIL"
		if check.OK {
			status = "ok"
		}
		fmt.Printf("%-5s %-14s %s\n", status, check.Name, check.Detail)
	}
	return nil
}

func commandOutput(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s: %w", strings.TrimSpace(string(out)), err)
	}
	return strings.TrimSpace(string(out)), nil
}

func firstLine(s string) string {
	if index := strings.IndexByte(s, '\n'); index >= 0 {
		return strings.TrimSpace(s[:index])
	}
	return strings.TrimSpace(s)
}
