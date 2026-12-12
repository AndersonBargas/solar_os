package main

import (
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

type elfReport struct {
	Path       string   `json:"path"`
	Size       int64    `json:"size"`
	MaxSize    int64    `json:"max_size"`
	SizeOK     bool     `json:"size_ok"`
	SHA256     string   `json:"sha256"`
	Machine    string   `json:"machine"`
	MachineOK  bool     `json:"machine_ok"`
	Type       string   `json:"type"`
	Entry      uint64   `json:"entry"`
	Imports    []string `json:"imports"`
	ImportNote string   `json:"import_note,omitempty"`
}

func cmdELF(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("elf: expected inspect")
	}
	switch args[0] {
	case "inspect":
		return elfInspect(ctx, args[1:])
	case "-h", "--help", "help":
		fmt.Fprintln(os.Stdout, `solar elf - native ELF helpers

  solar elf inspect <file> [--json] [--max-size bytes] [--machine name]`)
		return nil
	default:
		return fmt.Errorf("elf: unknown subcommand %q", args[0])
	}
}

func elfInspect(_ context.Context, args []string) error {
	fs := flag.NewFlagSet("solar elf inspect", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	jsonOut := fs.Bool("json", false, "print JSON")
	maxSize := fs.Int64("max-size", 2*1024*1024, "maximum ELF size in bytes")
	machine := fs.String("machine", "EM_XTENSA", "expected ELF machine (empty skips the check)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: solar elf inspect <file>")
	}
	filePath := fs.Arg(0)
	info, err := os.Stat(filePath)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", filePath)
	}
	report, err := inspectELF(filePath, info.Size(), *maxSize, *machine)
	if err != nil {
		return err
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return err
		}
	} else {
		limit := "disabled"
		if report.MaxSize > 0 {
			limit = fmt.Sprintf("%d bytes", report.MaxSize)
		}
		fmt.Printf("path:     %s\n", report.Path)
		fmt.Printf("size:     %d bytes (limit %s) %s\n", report.Size, limit, okText(report.SizeOK))
		fmt.Printf("sha256:   %s\n", report.SHA256)
		fmt.Printf("machine:  %s %s\n", report.Machine, okText(report.MachineOK))
		fmt.Printf("type:     %s entry=0x%x\n", report.Type, report.Entry)
		fmt.Printf("imports:  %d\n", len(report.Imports))
		for _, symbol := range report.Imports {
			fmt.Printf("  - %s\n", symbol)
		}
	}
	if !report.SizeOK {
		return fmt.Errorf("ELF is larger than the %d-byte limit", report.MaxSize)
	}
	if !report.MachineOK {
		return fmt.Errorf("ELF machine is %s, expected %s", report.Machine, *machine)
	}
	return nil
}

func inspectELF(filePath string, size, maxSize int64, expectedMachine string) (elfReport, error) {
	report := elfReport{
		Path:      filePath,
		Size:      size,
		MaxSize:   maxSize,
		SizeOK:    maxSize <= 0 || size <= maxSize,
		MachineOK: expectedMachine == "" || expectedMachine == "any",
	}
	file, err := elf.Open(filePath)
	if err != nil {
		return report, fmt.Errorf("open ELF: %w", err)
	}
	defer file.Close()

	report.Machine = file.Machine.String()
	report.Type = file.Type.String()
	report.Entry = file.Entry
	if expectedMachine != "" && expectedMachine != "any" {
		report.MachineOK = strings.EqualFold(report.Machine, expectedMachine)
	}

	imports, err := file.ImportedSymbols()
	if err != nil {
		report.ImportNote = err.Error()
	} else {
		seen := make(map[string]struct{}, len(imports))
		for _, symbol := range imports {
			name := symbol.Name
			if name == "" {
				continue
			}
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			report.Imports = append(report.Imports, name)
		}
		sort.Strings(report.Imports)
	}

	hash := sha256.New()
	hashFile, err := os.Open(filePath)
	if err != nil {
		return report, fmt.Errorf("open ELF for hashing: %w", err)
	}
	if _, err := io.Copy(hash, hashFile); err != nil {
		hashFile.Close()
		return report, fmt.Errorf("hash ELF: %w", err)
	}
	if err := hashFile.Close(); err != nil {
		return report, err
	}
	report.SHA256 = hex.EncodeToString(hash.Sum(nil))
	return report, nil
}

func okText(ok bool) string {
	if ok {
		return "[ok]"
	}
	return "[FAIL]"
}
