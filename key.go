package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

type keyReport struct {
	Path        string `json:"path"`
	Type        string `json:"type"`
	Curve       string `json:"curve,omitempty"`
	Fingerprint string `json:"sha256_fingerprint"`
}

func cmdKey(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("key: expected generate or inspect")
	}
	switch args[0] {
	case "generate":
		return keyGenerate(args[1:])
	case "inspect":
		return keyInspect(args[1:])
	case "-h", "--help", "help":
		fmt.Fprintln(os.Stdout, `solar key - catalog signing keys

  solar key generate --out <directory> [--force]
  solar key inspect <private-or-public.pem> [--json]`)
		return nil
	default:
		return fmt.Errorf("key: unknown subcommand %q", args[0])
	}
}

func keyGenerate(args []string) error {
	fs := flag.NewFlagSet("solar key generate", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	outDir := fs.String("out", "", "output directory")
	force := fs.Bool("force", false, "overwrite existing keys")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *outDir == "" {
		return errors.New("--out is required")
	}
	privatePath := filepath.Join(*outDir, "private.pem")
	publicPath := filepath.Join(*outDir, "public.pem")
	if !*force {
		for _, path := range []string{privatePath, publicPath} {
			if _, err := os.Stat(path); err == nil {
				return fmt.Errorf("%s exists (use --force)", path)
			}
		}
	}
	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	privateDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	publicDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	if err := os.WriteFile(privatePath, pem.EncodeToMemory(&pem.Block{
		Type: "EC PRIVATE KEY", Bytes: privateDER,
	}), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(publicPath, pem.EncodeToMemory(&pem.Block{
		Type: "PUBLIC KEY", Bytes: publicDER,
	}), 0o644); err != nil {
		return err
	}
	fingerprint := sha256.Sum256(publicDER)
	fmt.Printf("private: %s\n", privatePath)
	fmt.Printf("public:  %s\n", publicPath)
	fmt.Printf("curve:   %s\n", key.Curve.Params().Name)
	fmt.Printf("sha256:  %s\n", hex.EncodeToString(fingerprint[:]))
	return nil
}

func keyInspect(args []string) error {
	fs := flag.NewFlagSet("solar key inspect", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	jsonOut := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: solar key inspect <private-or-public.pem>")
	}
	path := fs.Arg(0)
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return errors.New("not a PEM file")
	}
	report := keyReport{Path: path, Type: block.Type}
	var public *ecdsa.PublicKey
	switch block.Type {
	case "PUBLIC KEY":
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return err
		}
		var ok bool
		public, ok = parsed.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("public key is not ECDSA")
		}
		der := block.Bytes
		sum := sha256.Sum256(der)
		report.Fingerprint = hex.EncodeToString(sum[:])
	case "EC PRIVATE KEY":
		private, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return err
		}
		public = &private.PublicKey
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return err
		}
		private, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return errors.New("private key is not ECDSA")
		}
		public = &private.PublicKey
	default:
		return fmt.Errorf("unsupported PEM type %q", block.Type)
	}
	if public == nil {
		return errors.New("could not derive public key")
	}
	report.Curve = public.Curve.Params().Name
	if report.Fingerprint == "" {
		der, err := x509.MarshalPKIXPublicKey(public)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(der)
		report.Fingerprint = hex.EncodeToString(sum[:])
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	fmt.Printf("path:        %s\n", report.Path)
	fmt.Printf("type:        %s\n", report.Type)
	fmt.Printf("curve:       %s\n", report.Curve)
	fmt.Printf("sha256:      %s\n", report.Fingerprint)
	return nil
}
