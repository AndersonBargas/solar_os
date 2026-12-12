package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestBuildCatalogSignsAndCopiesArtifact(t *testing.T) {
	dir := t.TempDir()
	packageDir := filepath.Join(dir, "package")
	artifactPath := filepath.Join(packageDir, "job", "cloudflared", "9.9.9", "deadbeef.elf")
	if err := os.MkdirAll(filepath.Dir(artifactPath), 0o755); err != nil {
		t.Fatal(err)
	}
	artifact := []byte("fake-elf")
	if err := os.WriteFile(artifactPath, artifact, 0o644); err != nil {
		t.Fatal(err)
	}
	entry := map[string]any{
		"type":    "job",
		"id":      "cloudflared",
		"name":    "cloudflared",
		"version": "9.9.9",
		"artifact": map[string]any{
			"path":   "job/cloudflared/9.9.9/deadbeef.elf",
			"sha256": "deadbeef",
		},
	}
	entryData, _ := json.Marshal(entry)
	if err := os.WriteFile(filepath.Join(packageDir, "catalog-entry.json"), entryData, 0o644); err != nil {
		t.Fatal(err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "private.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{
		Type: "EC PRIVATE KEY", Bytes: keyDER,
	}), 0o600); err != nil {
		t.Fatal(err)
	}

	result, err := buildCatalog(catalogBuildOptions{
		packageDir:  packageDir,
		outDir:      filepath.Join(dir, "catalog"),
		hostVersion: "4.19.5",
		target:      "esp32s3",
		nativeABI:   1,
		privateKey:  keyPath,
	})
	if err != nil {
		t.Fatal(err)
	}

	catalogData, err := os.ReadFile(result.CatalogPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Schema        string `json:"schema"`
		SchemaVersion int    `json:"schema_version"`
		Host          struct {
			Version string `json:"version"`
			Target  string `json:"target"`
		} `json:"host"`
		Modules []struct {
			ID       string `json:"id"`
			Artifact struct {
				Path string `json:"path"`
			} `json:"artifact"`
		} `json:"modules"`
	}
	if err := json.Unmarshal(catalogData, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Schema != "solaros.module_catalog" || doc.SchemaVersion != 3 {
		t.Fatalf("unexpected schema: %+v", doc)
	}
	if doc.Host.Version != "4.19.5" || doc.Host.Target != "esp32s3" {
		t.Fatalf("unexpected host: %+v", doc.Host)
	}
	if len(doc.Modules) != 1 || doc.Modules[0].ID != "cloudflared" {
		t.Fatalf("unexpected modules: %+v", doc.Modules)
	}

	sig, err := os.ReadFile(filepath.Join(filepath.Dir(result.CatalogPath), "catalog.sig.der"))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(catalogData)
	if !ecdsa.VerifyASN1(&key.PublicKey, digest[:], sig) {
		t.Fatal("catalog signature does not verify")
	}

	copied, err := os.ReadFile(filepath.Join(filepath.Dir(result.CatalogPath),
		"job", "cloudflared", "9.9.9", "deadbeef.elf"))
	if err != nil {
		t.Fatal(err)
	}
	if string(copied) != string(artifact) {
		t.Fatal("artifact was not copied")
	}
}

func TestCatalogRejectsUnsafeHostVersion(t *testing.T) {
	err := validateCatalogOptions(&catalogBuildOptions{
		packageDir: ".", outDir: ".", hostVersion: "..", target: "esp32s3",
		nativeABI: 1, privateKey: "key.pem",
	})
	if err == nil {
		t.Fatal("expected unsafe host version to be rejected")
	}
}

func TestValidateRunOptionsRejectsNonHTTPCatalog(t *testing.T) {
	err := validateRunOptions(&workflowRunOptions{
		repo: "owner/repo", ref: "beta", environment: "target", workflowRef: "ci/workflows",
		catalogURL: "ftp://example.com/catalog",
	})
	if err == nil {
		t.Fatal("expected non-HTTP catalog URL to be rejected")
	}
}

func TestVirtualCatalogServesInMemory(t *testing.T) {
	dir := t.TempDir()
	elfPath := filepath.Join(dir, "job.elf")
	if err := os.WriteFile(elfPath, []byte("virtual-elf"), 0o644); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "private.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{
		Type: "EC PRIVATE KEY", Bytes: keyDER,
	}), 0o600); err != nil {
		t.Fatal(err)
	}

	catalog, err := buildVirtualCatalog(virtualCatalogOptions{
		elf:         elfPath,
		hostVersion: "4.19.5",
		privateKey:  keyPath,
		id:          "cloudflared",
		version:     "9.9.9",
		target:      "esp32s3",
		nativeABI:   1,
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(catalog)
	defer server.Close()

	catalogResp, err := http.Get(server.URL + catalog.catalogPath)
	if err != nil {
		t.Fatal(err)
	}
	defer catalogResp.Body.Close()
	if catalogResp.StatusCode != http.StatusOK {
		t.Fatalf("catalog status: %d", catalogResp.StatusCode)
	}
	catalogData, err := io.ReadAll(catalogResp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Modules []struct {
			ID       string `json:"id"`
			Version  string `json:"version"`
			Artifact struct {
				Path string `json:"path"`
			} `json:"artifact"`
		} `json:"modules"`
	}
	if err := json.Unmarshal(catalogData, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Modules) != 1 || doc.Modules[0].ID != "cloudflared" ||
		doc.Modules[0].Version != "9.9.9" {
		t.Fatalf("unexpected virtual module: %+v", doc.Modules)
	}

	sigResp, err := http.Get(server.URL + catalog.sigDERPath)
	if err != nil {
		t.Fatal(err)
	}
	defer sigResp.Body.Close()
	sig, err := io.ReadAll(sigResp.Body)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(catalogData)
	if !ecdsa.VerifyASN1(&key.PublicKey, digest[:], sig) {
		t.Fatal("virtual catalog signature does not verify")
	}

	if len(catalog.artifactList) != 1 {
		t.Fatalf("expected one artifact, got %v", catalog.artifactList)
	}
	artifactResp, err := http.Get(server.URL + catalog.artifactList[0])
	if err != nil {
		t.Fatal(err)
	}
	defer artifactResp.Body.Close()
	artifact, err := io.ReadAll(artifactResp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(artifact) != "virtual-elf" {
		t.Fatal("virtual ELF was not served")
	}
}
