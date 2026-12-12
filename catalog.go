package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

type catalogBuildOptions struct {
	packageDir   string
	outDir       string
	hostVersion  string
	target       string
	nativeABI    int
	sourceCommit string
	privateKey   string
	quiet        bool
}

type catalogResult struct {
	CatalogPath string `json:"catalog"`
	Signature   string `json:"signature"`
	Artifact    string `json:"artifact"`
}

var safeCatalogPart = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

func cmdCatalog(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("catalog: expected build or serve")
	}
	switch args[0] {
	case "build":
		return catalogBuild(args[1:])
	case "serve":
		return catalogServe(ctx, args[1:])
	case "-h", "--help", "help":
		fmt.Fprintln(os.Stdout, `solar catalog - module catalog helpers

  solar catalog build [flags]    Build and sign a catalog for one firmware version
  solar catalog serve [flags]    Serve a catalog directory over HTTP`)
		return nil
	default:
		return fmt.Errorf("catalog: unknown subcommand %q", args[0])
	}
}

func catalogBuild(args []string) error {
	fs := flag.NewFlagSet("solar catalog build", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	opts := catalogBuildOptions{}
	fs.StringVar(&opts.packageDir, "package", "dist/cloudflared", "package directory from package.sh")
	fs.StringVar(&opts.outDir, "out", "dist/catalog", "catalog repository output directory")
	fs.StringVar(&opts.hostVersion, "host-version", "", "firmware version (for example 4.19.5)")
	fs.StringVar(&opts.target, "target", "esp32s3", "firmware target")
	fs.IntVar(&opts.nativeABI, "native-abi", 1, "native module ABI")
	fs.StringVar(&opts.sourceCommit, "source-commit", "", "optional firmware source commit")
	fs.StringVar(&opts.privateKey, "private-key", "", "PEM private key used to sign the catalog")
	fs.BoolVar(&opts.quiet, "quiet", false, "only print the catalog path")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if err := validateCatalogOptions(&opts); err != nil {
		return err
	}
	result, err := buildCatalog(opts)
	if err != nil {
		return err
	}
	if opts.quiet {
		fmt.Fprintln(os.Stdout, result.CatalogPath)
		return nil
	}
	fmt.Printf("catalog:   %s\n", result.CatalogPath)
	fmt.Printf("signature: %s\n", result.Signature)
	fmt.Printf("artifact:  %s\n", result.Artifact)
	return nil
}

func validateCatalogOptions(opts *catalogBuildOptions) error {
	if opts.packageDir == "" {
		return errors.New("--package is required")
	}
	if opts.outDir == "" {
		return errors.New("--out is required")
	}
	if opts.privateKey == "" {
		return errors.New("--private-key is required")
	}
	if !safeCatalogPart.MatchString(opts.hostVersion) || opts.hostVersion == "." || opts.hostVersion == ".." {
		return errors.New("--host-version must contain only letters, digits, dot, dash or underscore")
	}
	if !safeCatalogPart.MatchString(opts.target) {
		return errors.New("--target must contain only letters, digits, dot, dash or underscore")
	}
	if opts.nativeABI <= 0 {
		return errors.New("--native-abi must be positive")
	}
	return nil
}

func encodeCatalog(entryData []byte, hostVersion, target string, nativeABI int,
	sourceCommit string) ([]byte, error) {
	return encodeCatalogModules([][]byte{entryData}, hostVersion, target, nativeABI, sourceCommit)
}

func encodeCatalogModules(entries [][]byte, hostVersion, target string, nativeABI int,
	sourceCommit string) ([]byte, error) {
	host := map[string]any{
		"version":    hostVersion,
		"target":     target,
		"native_abi": nativeABI,
	}
	if sourceCommit != "" {
		host["source_commit"] = sourceCommit
	}
	modules := make([]json.RawMessage, 0, len(entries))
	for _, entry := range entries {
		modules = append(modules, json.RawMessage(entry))
	}
	doc := map[string]any{
		"schema":         "solaros.module_catalog",
		"schema_version": 3,
		"project":        "SolarOS",
		"host":           host,
		"modules":        modules,
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func signCatalog(key *ecdsa.PrivateKey, data []byte) ([]byte, error) {
	digest := sha256.Sum256(data)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		return nil, fmt.Errorf("sign catalog: %w", err)
	}
	return signature, nil
}

func buildCatalog(opts catalogBuildOptions) (catalogResult, error) {
	entryPath := filepath.Join(opts.packageDir, "catalog-entry.json")
	entryData, err := os.ReadFile(entryPath)
	if err != nil {
		return catalogResult{}, fmt.Errorf("read %s: %w", entryPath, err)
	}

	var meta struct {
		Artifact struct {
			Path string `json:"path"`
		} `json:"artifact"`
	}
	if err := json.Unmarshal(entryData, &meta); err != nil {
		return catalogResult{}, fmt.Errorf("parse %s: %w", entryPath, err)
	}
	artifactPath := filepath.Clean(filepath.FromSlash(meta.Artifact.Path))
	if meta.Artifact.Path == "" || filepath.IsAbs(artifactPath) ||
		artifactPath == ".." || strings.HasPrefix(artifactPath, ".."+string(os.PathSeparator)) {
		return catalogResult{}, fmt.Errorf("unsafe artifact path %q", meta.Artifact.Path)
	}
	sourceArtifact := filepath.Join(opts.packageDir, artifactPath)
	info, err := os.Stat(sourceArtifact)
	if err != nil {
		return catalogResult{}, fmt.Errorf("artifact %s: %w", sourceArtifact, err)
	}
	if !info.Mode().IsRegular() {
		return catalogResult{}, fmt.Errorf("artifact %s is not a regular file", sourceArtifact)
	}

	hostDir := filepath.Join(opts.outDir, opts.hostVersion)
	destArtifact := filepath.Join(hostDir, artifactPath)
	if err := copyFile(sourceArtifact, destArtifact, 0o644); err != nil {
		return catalogResult{}, err
	}

	sourceCommit := opts.sourceCommit
	if sourceCommit == "" {
		sourceCommit = currentGitCommit()
	}
	catalogData, err := encodeCatalog(entryData, opts.hostVersion, opts.target,
		opts.nativeABI, sourceCommit)
	if err != nil {
		return catalogResult{}, err
	}
	catalogPath := filepath.Join(hostDir, "catalog.json")
	if err := os.WriteFile(catalogPath, catalogData, 0o644); err != nil {
		return catalogResult{}, err
	}

	key, err := loadECPrivateKey(opts.privateKey)
	if err != nil {
		return catalogResult{}, err
	}
	signature, err := signCatalog(key, catalogData)
	if err != nil {
		return catalogResult{}, err
	}
	sigDERPath := filepath.Join(hostDir, "catalog.sig.der")
	if err := os.WriteFile(sigDERPath, signature, 0o644); err != nil {
		return catalogResult{}, err
	}
	sigPath := filepath.Join(hostDir, "catalog.sig")
	sigText := base64.StdEncoding.EncodeToString(signature) + "\n"
	if err := os.WriteFile(sigPath, []byte(sigText), 0o644); err != nil {
		return catalogResult{}, err
	}
	return catalogResult{CatalogPath: catalogPath, Signature: sigPath, Artifact: destArtifact}, nil
}

func loadECPrivateKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("private key is not PEM")
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse EC private key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("private key is not ECDSA")
	}
	return key, nil
}

func copyFile(source, destination string, mode os.FileMode) error {
	in, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("open %s: %w", source, err)
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return fmt.Errorf("create %s: %w", destination, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return fmt.Errorf("copy %s: %w", destination, err)
	}
	if err := out.Close(); err != nil {
		return err
	}
	return nil
}

func currentGitCommit() string {
	cmd := exec.Command("git", "rev-parse", "HEAD")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
