package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func cmdFirmware(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("firmware: expected build")
	}
	switch args[0] {
	case "build":
		return firmwareBuild(ctx, args[1:])
	case "-h", "--help", "help":
		fmt.Fprintln(os.Stdout, `solar firmware - local firmware helpers

  solar firmware build [flags]   Build with pio and optional catalog settings`)
		return nil
	default:
		return fmt.Errorf("firmware: unknown subcommand %q", args[0])
	}
}

func firmwareBuild(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("solar firmware build", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	environment := fs.String("environment", "seeed_reterminal_sticky", "PlatformIO environment")
	fs.StringVar(environment, "env", "seeed_reterminal_sticky", "alias for --environment")
	catalogURL := fs.String("catalog-url", "", "custom module catalog base URL")
	publicKey := fs.String("public-key", "", "PEM public key matching a custom catalog")
	projectDir := fs.String("project-dir", ".", "SolarOS project directory")
	dryRun := fs.Bool("dry-run", false, "print the command instead of running it")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if strings.TrimSpace(*environment) == "" {
		return errors.New("--environment is required")
	}
	if *catalogURL != "" && !strings.HasPrefix(*catalogURL, "http://") &&
		!strings.HasPrefix(*catalogURL, "https://") {
		return errors.New("--catalog-url must start with http:// or https://")
	}
	var extraEnv []string
	if *catalogURL != "" {
		extraEnv = append(extraEnv, "SOLAR_OS_MODULE_REPOSITORY_URL="+*catalogURL)
	}
	if *publicKey != "" {
		abs, err := filepath.Abs(*publicKey)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(abs)
		if err != nil {
			return fmt.Errorf("read public key: %w", err)
		}
		if !strings.Contains(string(data), "BEGIN PUBLIC KEY") {
			return fmt.Errorf("%s is not a PEM public key", abs)
		}
		extraEnv = append(extraEnv, "SOLAR_OS_OTA_PUBLIC_KEY_FILE="+abs)
	}
	projectRoot := resolveProjectDir(*projectDir)
	pio := pioBinary(projectRoot)
	pioArgs := []string{"run", "-e", *environment}
	if *dryRun {
		for _, item := range extraEnv {
			fmt.Printf("export %s\n", shellQuote(item))
		}
		fmt.Printf("cd %s && %s %s\n", shellQuote(projectRoot), shellQuote(pio),
			strings.Join(pioArgs, " "))
		return nil
	}
	if _, ok := lookPath(pio); !ok {
		return errors.New("pio not found (set SOLAR_PIO)")
	}
	return runExternalInDir(ctx, pio, pioArgs, extraEnv, projectRoot)
}

func runExternalInDir(ctx context.Context, name string, args, extraEnv []string, dir string) error {
	cmd := execCommand(ctx, name, args...)
	cmd.Dir = dir
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func cmdFlash(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("solar flash", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	image := fs.String("image", "", "full firmware image to write at 0x0")
	port := fs.String("port", "", "serial port (for example /dev/cu.usbmodem...)")
	baud := fs.Int("baud", 460800, "flash baud rate")
	chip := fs.String("chip", "esp32s3", "chip name")
	dryRun := fs.Bool("dry-run", false, "print the command instead of running it")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *image == "" {
		return errors.New("--image is required")
	}
	if *port == "" {
		return errors.New("--port is required")
	}
	if *dryRun {
		fmt.Println(commandLine("python3", flashArgs(*image, *port, *chip, *baud)))
		return nil
	}
	return flashImage(ctx, *image, *port, *chip, *baud)
}

func flashArgs(image, port, chip string, baud int) []string {
	return []string{"-m", "esptool", "--chip", chip, "-p", port, "-b", fmt.Sprint(baud),
		"write_flash", "0x0", image}
}

func flashImage(ctx context.Context, image, port, chip string, baud int) error {
	if _, ok := lookPath("python3"); !ok {
		return errors.New("python3 not found in PATH")
	}
	return runExternal(ctx, "python3", flashArgs(image, port, chip, baud), nil)
}

func cmdMonitor(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("solar monitor", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	port := fs.String("port", "", "serial port")
	baud := fs.Int("baud", 115200, "monitor baud rate")
	projectDir := fs.String("project-dir", ".", "SolarOS project directory")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	command := []string{"device", "monitor", "-b", fmt.Sprint(*baud)}
	if *port != "" {
		command = append(command, "-p", *port)
	}
	projectRoot := resolveProjectDir(*projectDir)
	pio := pioBinary(projectRoot)
	if _, ok := lookPath(pio); !ok {
		return errors.New("pio not found (set SOLAR_PIO)")
	}
	return runExternalInDir(ctx, pio, command, nil, projectRoot)
}
