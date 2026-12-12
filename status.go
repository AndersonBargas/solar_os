package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type statusReport struct {
	Branch     string   `json:"branch,omitempty"`
	Commit     string   `json:"commit,omitempty"`
	Dirty      bool     `json:"dirty"`
	SerialPort []string `json:"serial_ports"`
	PIO        string   `json:"pio,omitempty"`
	GH         string   `json:"gh,omitempty"`
	LatestRun  *ghRun   `json:"latest_run,omitempty"`
	RunError   string   `json:"run_error,omitempty"`
}

func cmdStatus(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("solar status", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	repo := fs.String("repo", defaultRepo(), "GitHub repository")
	workflow := fs.String("workflow", defaultWorkflow(), "workflow file")
	jsonOut := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	report := statusReport{}
	if output, err := commandOutput(ctx, "git", "branch", "--show-current"); err == nil {
		report.Branch = strings.TrimSpace(output)
	}
	if output, err := commandOutput(ctx, "git", "rev-parse", "--short=12", "HEAD"); err == nil {
		report.Commit = strings.TrimSpace(output)
	}
	if output, err := commandOutput(ctx, "git", "status", "--porcelain"); err == nil {
		report.Dirty = strings.TrimSpace(output) != ""
	}
	ports, _ := filepath.Glob("/dev/cu.*")
	report.SerialPort = ports
	if path, ok := lookPath(pioBinary(".")); ok {
		report.PIO = path
	}
	if path, ok := lookPath(ghBinary()); ok {
		report.GH = path
	}
	if report.GH != "" {
		runs, err := listRuns(ctx, *repo, *workflow, 1)
		if err != nil {
			report.RunError = err.Error()
		} else if len(runs) > 0 {
			report.LatestRun = &runs[0]
		}
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	fmt.Printf("branch:   %s\n", emptyDash(report.Branch))
	fmt.Printf("commit:   %s%s\n", emptyDash(report.Commit), dirtyText(report.Dirty))
	fmt.Printf("pio:      %s\n", emptyDash(report.PIO))
	fmt.Printf("gh:       %s\n", emptyDash(report.GH))
	fmt.Printf("serial:   %s\n", emptyDash(strings.Join(report.SerialPort, ", ")))
	if report.LatestRun != nil {
		fmt.Printf("last run: %d %s/%s %s\n", report.LatestRun.DatabaseID,
			report.LatestRun.Status, emptyDash(report.LatestRun.Conclusion), report.LatestRun.URL)
	} else if report.RunError != "" {
		fmt.Printf("last run: unavailable: %s\n", report.RunError)
	}
	return nil
}

func emptyDash(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

func dirtyText(dirty bool) string {
	if dirty {
		return " (dirty)"
	}
	return ""
}
