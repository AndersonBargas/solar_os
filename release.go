package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
)

type releaseReport struct {
	Catalog   string `json:"catalog"`
	Signature string `json:"signature"`
	Artifact  string `json:"artifact"`
	Verified  bool   `json:"verified"`
}

func cmdRelease(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("release: expected module")
	}
	switch args[0] {
	case "module":
		return releaseModule(ctx, args[1:])
	case "-h", "--help", "help":
		fmt.Fprintln(os.Stdout, `solar release - release helpers

  solar release module --package dist/cloudflared --host-version 4.19.5 \
      --private-key key.pem --out dist/release [--public-key public.pem]`)
		return nil
	default:
		return fmt.Errorf("release: unknown subcommand %q", args[0])
	}
}

func releaseModule(_ context.Context, args []string) error {
	fs := flag.NewFlagSet("solar release module", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	packageDir := fs.String("package", "dist/cloudflared", "package directory")
	outDir := fs.String("out", "dist/release", "release output directory")
	hostVersion := fs.String("host-version", "", "firmware version")
	target := fs.String("target", "esp32s3", "firmware target")
	nativeABI := fs.Int("native-abi", 1, "native module ABI")
	sourceCommit := fs.String("source-commit", "", "firmware source commit")
	privateKey := fs.String("private-key", "", "signing key")
	publicKey := fs.String("public-key", "", "public key used to verify the signature")
	jsonOut := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *hostVersion == "" {
		return errors.New("--host-version is required")
	}
	if *privateKey == "" {
		return errors.New("--private-key is required")
	}
	result, err := buildCatalog(catalogBuildOptions{
		packageDir: *packageDir, outDir: *outDir, hostVersion: *hostVersion,
		target: *target, nativeABI: *nativeABI, sourceCommit: *sourceCommit,
		privateKey: *privateKey,
	})
	if err != nil {
		return err
	}
	report := releaseReport{
		Catalog: result.CatalogPath, Signature: result.Signature, Artifact: result.Artifact,
	}
	if *publicKey != "" {
		if err := verifyCatalog(*publicKey, result.CatalogPath, result.Signature+".der"); err != nil {
			return err
		}
		report.Verified = true
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	fmt.Printf("catalog:   %s\n", report.Catalog)
	fmt.Printf("signature: %s\n", report.Signature)
	fmt.Printf("artifact:  %s\n", report.Artifact)
	if report.Verified {
		fmt.Println("verified:  true")
	}
	return nil
}

func verifyCatalog(publicKeyPath, catalogPath, signaturePath string) error {
	data, err := os.ReadFile(catalogPath)
	if err != nil {
		return err
	}
	signature, err := os.ReadFile(signaturePath)
	if err != nil {
		return err
	}
	keyData, err := os.ReadFile(publicKeyPath)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(keyData)
	if block == nil {
		return errors.New("public key is not PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return err
	}
	public, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("public key is not ECDSA")
	}
	digest := sha256.Sum256(data)
	if !ecdsa.VerifyASN1(public, digest[:], signature) {
		return errors.New("catalog signature does not verify")
	}
	return nil
}
