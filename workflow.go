package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type workflowRunOptions struct {
	ref         string
	environment string
	catalogURL  string
	publicKey   string
	workflowRef string
	repo        string
	workflow    string
	watch       bool
	download    string
	flash       bool
	port        string
	baud        int
	chip        string
	dryRun      bool
	jsonOut     bool
	findTimeout time.Duration
}

type ghRun struct {
	DatabaseID  int64  `json:"databaseId"`
	DisplayName string `json:"displayTitle"`
	Event       string `json:"event"`
	HeadBranch  string `json:"headBranch"`
	Status      string `json:"status"`
	Conclusion  string `json:"conclusion"`
	CreatedAt   string `json:"createdAt"`
	URL         string `json:"url"`
}

func cmdWorkflow(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("workflow: expected run, list or view")
	}
	switch args[0] {
	case "run":
		return workflowRun(ctx, args[1:])
	case "list", "ls":
		return workflowList(ctx, args[1:])
	case "view", "show":
		return workflowView(ctx, args[1:])
	case "-h", "--help", "help":
		fmt.Fprintln(os.Stdout, `solar workflow - firmware workflow helpers

  solar workflow run  [flags]     Dispatch build-firmware.yml
  solar workflow list [flags]     List recent runs
  solar workflow view <run-id>    Show a run with gh`)
		return nil
	default:
		return fmt.Errorf("workflow: unknown subcommand %q", args[0])
	}
}

func workflowRun(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("solar workflow run", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	opts := workflowRunOptions{}
	fs.StringVar(&opts.ref, "ref", "beta", "branch, tag or commit to build")
	fs.StringVar(&opts.environment, "environment", "seeed_reterminal_sticky", "PlatformIO environment")
	fs.StringVar(&opts.environment, "env", "seeed_reterminal_sticky", "alias for --environment")
	fs.StringVar(&opts.catalogURL, "catalog-url", "", "custom module catalog base URL")
	fs.StringVar(&opts.publicKey, "public-key", "", "PEM public key matching a custom catalog")
	fs.StringVar(&opts.workflowRef, "workflow-ref", "ci/workflows", "ref that contains the workflow file")
	fs.StringVar(&opts.repo, "repo", defaultRepo(), "GitHub repository (owner/name)")
	fs.StringVar(&opts.workflow, "workflow", defaultWorkflow(), "workflow file name or ID")
	fs.BoolVar(&opts.watch, "watch", false, "wait for the run to finish")
	fs.StringVar(&opts.download, "download", "", "download artifacts to this directory")
	fs.BoolVar(&opts.flash, "flash", false, "download the run and flash the newest full.bin")
	fs.StringVar(&opts.port, "port", "", "serial port for --flash")
	fs.IntVar(&opts.baud, "baud", 460800, "flash baud rate for --flash")
	fs.StringVar(&opts.chip, "chip", "esp32s3", "chip name for --flash")
	fs.BoolVar(&opts.dryRun, "dry-run", false, "print the gh command instead of running it")
	fs.BoolVar(&opts.jsonOut, "json", false, "print the run as JSON")
	fs.DurationVar(&opts.findTimeout, "find-timeout", 45*time.Second, "how long to wait for the run to appear")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if opts.flash {
		opts.watch = true
	}
	if err := validateRunOptions(&opts); err != nil {
		return err
	}
	if _, ok := lookPath(ghBinary()); !ok && !opts.dryRun {
		return fmt.Errorf("gh not found in PATH (set SOLAR_GH or install GitHub CLI)")
	}

	dispatchArgs := []string{
		"workflow", "run", opts.workflow,
		"--repo", opts.repo,
		"--ref", opts.workflowRef,
		"-f", "ref=" + opts.ref,
		"-f", "environment=" + opts.environment,
	}
	if opts.catalogURL != "" {
		dispatchArgs = append(dispatchArgs, "-f", "catalog_url="+opts.catalogURL)
	}
	if opts.flash && opts.port == "" {
		return errors.New("--port is required with --flash")
	}
	if opts.publicKey != "" {
		pem, err := os.ReadFile(opts.publicKey)
		if err != nil {
			return fmt.Errorf("read public key: %w", err)
		}
		encoded := base64.StdEncoding.EncodeToString([]byte(strings.TrimSpace(string(pem))))
		dispatchArgs = append(dispatchArgs, "-f", "ota_public_key="+encoded)
	}

	if opts.dryRun {
		fmt.Fprintln(os.Stdout, commandLine(ghBinary(), dispatchArgs))
		return nil
	}
	if opts.flash && opts.download == "" {
		tempDir, err := os.MkdirTemp("", "solar-artifacts-")
		if err != nil {
			return err
		}
		opts.download = tempDir
		defer os.RemoveAll(tempDir)
	}
	if err := runExternal(ctx, ghBinary(), dispatchArgs, nil); err != nil {
		return fmt.Errorf("dispatch workflow: %w", err)
	}

	run, err := waitForRun(ctx, opts)
	if err != nil {
		return err
	}
	if opts.jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(run); err != nil {
			return err
		}
	} else {
		fmt.Printf("run: %d\n", run.DatabaseID)
		fmt.Printf("url: %s\n", run.URL)
		fmt.Printf("ref: %s  env: %s\n", opts.ref, opts.environment)
		if opts.catalogURL != "" {
			fmt.Printf("catalog: %s\n", opts.catalogURL)
		}
	}

	if opts.watch {
		if err := runExternal(ctx, ghBinary(), []string{
			"run", "watch", fmt.Sprint(run.DatabaseID), "--repo", opts.repo, "--exit-status",
		}, nil); err != nil {
			return fmt.Errorf("workflow failed: %w", err)
		}
	}
	if opts.download != "" {
		if err := os.MkdirAll(opts.download, 0o755); err != nil {
			return err
		}
		if err := runExternal(ctx, ghBinary(), []string{
			"run", "download", fmt.Sprint(run.DatabaseID), "--repo", opts.repo, "--dir", opts.download,
		}, nil); err != nil {
			return fmt.Errorf("download artifacts: %w", err)
		}
		fmt.Printf("artifacts: %s\n", opts.download)
	}
	if opts.flash {
		image, err := findFullImage(opts.download)
		if err != nil {
			return err
		}
		fmt.Printf("flashing: %s -> %s\n", image, opts.port)
		if err := flashImage(ctx, image, opts.port, opts.chip, opts.baud); err != nil {
			return err
		}
	}
	return nil
}

func findFullImage(root string) (string, error) {
	var candidates []string
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() && strings.HasSuffix(info.Name(), "-full.bin") {
			candidates = append(candidates, path)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if len(candidates) == 0 {
		return "", fmt.Errorf("no *-full.bin artifact found under %s", root)
	}
	newest := candidates[0]
	newestInfo, _ := os.Stat(newest)
	for _, candidate := range candidates[1:] {
		info, statErr := os.Stat(candidate)
		if statErr == nil && (newestInfo == nil || info.ModTime().After(newestInfo.ModTime())) {
			newest = candidate
			newestInfo = info
		}
	}
	return newest, nil
}

func validateRunOptions(opts *workflowRunOptions) error {
	if strings.TrimSpace(opts.repo) == "" || !strings.Contains(opts.repo, "/") {
		return errors.New("--repo must be owner/name")
	}
	if strings.TrimSpace(opts.ref) == "" {
		return errors.New("--ref is required")
	}
	if strings.TrimSpace(opts.environment) == "" {
		return errors.New("--environment is required")
	}
	if strings.TrimSpace(opts.workflowRef) == "" {
		return errors.New("--workflow-ref is required")
	}
	if opts.catalogURL != "" && !strings.HasPrefix(opts.catalogURL, "http://") &&
		!strings.HasPrefix(opts.catalogURL, "https://") {
		return errors.New("--catalog-url must start with http:// or https://")
	}
	if opts.publicKey != "" {
		data, err := os.ReadFile(opts.publicKey)
		if err != nil {
			return fmt.Errorf("read public key: %w", err)
		}
		if !strings.Contains(string(data), "BEGIN PUBLIC KEY") {
			return fmt.Errorf("--public-key %s is not a PEM public key", opts.publicKey)
		}
	}
	return nil
}

func waitForRun(ctx context.Context, opts workflowRunOptions) (ghRun, error) {
	started := time.Now().Add(-5 * time.Second)
	deadline := time.Now().Add(opts.findTimeout)
	var lastErr error
	for {
		runs, err := listRuns(ctx, opts.repo, opts.workflow, 10)
		if err == nil {
			for _, run := range runs {
				if run.Event != "workflow_dispatch" {
					continue
				}
				if opts.workflowRef != "" && run.HeadBranch != opts.workflowRef {
					continue
				}
				created, parseErr := time.Parse(time.RFC3339, run.CreatedAt)
				if parseErr == nil && created.Before(started) {
					continue
				}
				return run, nil
			}
			lastErr = errors.New("run not listed yet")
		} else {
			lastErr = err
		}
		if time.Now().After(deadline) {
			if lastErr != nil {
				return ghRun{}, fmt.Errorf("find workflow run: %w", lastErr)
			}
			return ghRun{}, errors.New("find workflow run: timed out")
		}
		select {
		case <-ctx.Done():
			return ghRun{}, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

func listRuns(ctx context.Context, repo, workflow string, limit int) ([]ghRun, error) {
	cmd := exec.CommandContext(ctx, ghBinary(),
		"run", "list",
		"--repo", repo,
		"--workflow", workflow,
		"--limit", fmt.Sprint(limit),
		"--json", "databaseId,displayTitle,event,headBranch,status,conclusion,createdAt,url",
	)
	out, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && len(exitErr.Stderr) > 0 {
			return nil, fmt.Errorf("%s", strings.TrimSpace(string(exitErr.Stderr)))
		}
		return nil, err
	}
	var runs []ghRun
	if err := json.Unmarshal(out, &runs); err != nil {
		return nil, fmt.Errorf("parse gh run list: %w", err)
	}
	return runs, nil
}

func workflowList(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("solar workflow list", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	repo := fs.String("repo", defaultRepo(), "GitHub repository (owner/name)")
	workflow := fs.String("workflow", defaultWorkflow(), "workflow file name or ID")
	limit := fs.Int("limit", 10, "number of runs")
	jsonOut := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	runs, err := listRuns(ctx, *repo, *workflow, *limit)
	if err != nil {
		return err
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(runs)
	}
	for _, run := range runs {
		conclusion := run.Conclusion
		if conclusion == "" {
			conclusion = "-"
		}
		fmt.Printf("%-12d %-10s %-14s %-10s %s\n",
			run.DatabaseID, run.Status, conclusion, run.HeadBranch, run.DisplayName)
	}
	return nil
}

func workflowView(ctx context.Context, args []string) error {
	var runID string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		runID = args[0]
		args = args[1:]
	}
	fs := flag.NewFlagSet("solar workflow view", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	repo := fs.String("repo", defaultRepo(), "GitHub repository (owner/name)")
	logs := fs.Bool("log", false, "show logs")
	jsonOut := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if runID == "" {
		if fs.NArg() != 1 {
			return errors.New("usage: solar workflow view <run-id>")
		}
		runID = fs.Arg(0)
	}
	ghArgs := []string{"run", "view", runID, "--repo", *repo}
	if *logs {
		ghArgs = append(ghArgs, "--log")
	}
	if *jsonOut {
		ghArgs = append(ghArgs, "--json", "databaseId,displayTitle,event,headBranch,status,conclusion,createdAt,url")
	}
	return runExternal(ctx, ghBinary(), ghArgs, nil)
}
