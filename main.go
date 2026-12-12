// Command solar is the SolarOS developer/DevOps CLI.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
)

var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(2)
	}

	args := os.Args[2:]
	var err error
	switch os.Args[1] {
	case "version", "--version", "-v":
		fmt.Printf("solar %s\n", version)
	case "help", "-h", "--help":
		usage(os.Stdout)
	case "workflow", "wf":
		err = cmdWorkflow(ctx, args)
	case "catalog", "cat":
		err = cmdCatalog(ctx, args)
	case "elf":
		err = cmdELF(ctx, args)
	case "tunnel":
		err = cmdTunnel(ctx, args)
	case "key":
		err = cmdKey(ctx, args)
	case "release":
		err = cmdRelease(ctx, args)
	case "clean":
		err = cmdClean(ctx, args)
	case "status":
		err = cmdStatus(ctx, args)
	case "firmware", "fw":
		err = cmdFirmware(ctx, args)
	case "flash":
		err = cmdFlash(ctx, args)
	case "monitor", "serial":
		err = cmdMonitor(ctx, args)
	case "doctor":
		err = cmdDoctor(ctx, args)
	default:
		fmt.Fprintf(os.Stderr, "solar: unknown command %q\n\n", os.Args[1])
		usage(os.Stderr)
		os.Exit(2)
	}
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			fmt.Fprintf(os.Stderr, "solar: %v\n", err)
		}
		os.Exit(1)
	}
}

func usage(w *os.File) {
	fmt.Fprint(w, `solar - SolarOS developer/DevOps CLI

Usage:
  solar <command> [flags]

Commands:
  workflow run       Dispatch the firmware GHA workflow and optionally watch/download
  workflow list      List recent workflow runs
  workflow view      Show one run (gh run view)
  catalog build      Build and sign a per-firmware module catalog
  catalog serve      Serve a persistent or in-memory catalog over HTTP
  elf inspect        Inspect a native job ELF (size, hash, imports)
  tunnel check       Check DNS, tunnel ID and public HTTP response
  key generate       Generate a P-256 catalog signing keypair
  key inspect        Inspect a private or public signing key
  release module     Build and verify a signed module catalog
  clean              Remove dist/artifact output directories (dry-run by default)
  status             Show branch, latest run, PlatformIO and serial ports
  firmware build     Build a firmware image locally with pio
  flash              Flash a full image with esptool
  monitor            Open the PlatformIO serial monitor
  doctor             Check local prerequisites and GitHub auth
  version            Print the version

Environment:
  SOLAR_REPO        Default GitHub repository (owner/name)
  SOLAR_WORKFLOW    Default workflow file (build-firmware.yml)
  SOLAR_GH          Path to the gh binary (gh)

Run "solar <command> -h" for command flags.
`)
}

func defaultRepo() string {
	if v := strings.TrimSpace(os.Getenv("SOLAR_REPO")); v != "" {
		return v
	}
	return "AndersonBargas/solar_os"
}

func defaultWorkflow() string {
	if v := strings.TrimSpace(os.Getenv("SOLAR_WORKFLOW")); v != "" {
		return v
	}
	return "build-firmware.yml"
}

func ghBinary() string {
	if v := strings.TrimSpace(os.Getenv("SOLAR_GH")); v != "" {
		return v
	}
	return "gh"
}

func resolveProjectDir(start string) string {
	absolute, err := filepath.Abs(start)
	if err != nil {
		return start
	}
	for {
		if _, err := os.Stat(filepath.Join(absolute, "platformio.ini")); err == nil {
			return absolute
		}
		parent := filepath.Dir(absolute)
		if parent == absolute {
			return absolute
		}
		absolute = parent
	}
}

func pioBinary(projectDir string) string {
	if v := strings.TrimSpace(os.Getenv("SOLAR_PIO")); v != "" {
		return v
	}
	if path, ok := lookPath("pio"); ok {
		return path
	}
	root := resolveProjectDir(projectDir)
	for dir := root; ; dir = filepath.Dir(dir) {
		for _, relative := range []string{
			filepath.Join(".platformio-core", "penv", "bin", "pio"),
			filepath.Join(".venv", "bin", "pio"),
		} {
			candidate := filepath.Join(dir, relative)
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
				return candidate
			}
		}
		if filepath.Dir(dir) == dir {
			break
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		candidate := filepath.Join(home, ".platformio", "penv", "bin", "pio")
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return candidate
		}
	}
	return "pio"
}

// runExternal runs a command with inherited stdio and extra environment.
func runExternal(ctx context.Context, name string, args []string, extraEnv []string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	if err := cmd.Run(); err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return ctx.Err()
		}
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func execCommand(ctx context.Context, name string, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, name, args...)
}

func lookPath(name string) (string, bool) {
	path, err := exec.LookPath(name)
	return path, err == nil
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	if !strings.ContainsAny(s, " \t\n'\"\\$`!*?[]{}()<>|&;#") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func commandLine(name string, args []string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, shellQuote(name))
	for _, arg := range args {
		parts = append(parts, shellQuote(arg))
	}
	return strings.Join(parts, " ")
}
