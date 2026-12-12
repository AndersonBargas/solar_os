package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type moduleList []string

func (m *moduleList) String() string { return strings.Join(*m, ",") }
func (m *moduleList) Set(value string) error {
	*m = append(*m, value)
	return nil
}

type virtualCatalogOptions struct {
	elf            string
	packageDir     string
	modules        moduleList
	hostVersion    string
	privateKey     string
	id             string
	version        string
	name           string
	description    string
	moduleType     string
	lifecycleABI   int
	minimumHostAPI int
	target         string
	nativeABI      int
	watch          bool
}

type virtualEntry struct {
	entry        []byte
	artifactRel  string
	artifactFile string
}

type virtualArtifact struct {
	path string
	file string
	mod  time.Time
}

type virtualCatalog struct {
	label        string
	catalogPath  string
	catalog      []byte
	sigPath      string
	sig          []byte
	sigDERPath   string
	sigDER       []byte
	artifacts    map[string]virtualArtifact
	artifactList []string
	sources      []string
}

func catalogServe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("solar catalog serve", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	root := fs.String("root", "dist/catalog", "persistent catalog repository root")
	addr := fs.String("addr", "127.0.0.1:8088", "listen address (use 0.0.0.0:8088 for the LAN)")
	quiet := fs.Bool("quiet", false, "disable request logging")

	virtual := virtualCatalogOptions{}
	fs.StringVar(&virtual.elf, "elf", "", "ELF to serve in an in-memory catalog")
	fs.StringVar(&virtual.packageDir, "package", "", "package directory to serve in an in-memory catalog")
	fs.Var(&virtual.modules, "module", "additional module as id[=version]=path (repeatable)")
	fs.StringVar(&virtual.hostVersion, "host-version", "", "firmware version for the virtual catalog")
	fs.StringVar(&virtual.privateKey, "private-key", "", "signing key for the virtual catalog")
	fs.StringVar(&virtual.id, "id", "cloudflared", "module id for --elf")
	fs.StringVar(&virtual.version, "version", "", "module version for --elf")
	fs.StringVar(&virtual.name, "name", "", "module display name for --elf (default: id)")
	fs.StringVar(&virtual.description, "description", "virtual module served by solar", "module description for --elf")
	fs.StringVar(&virtual.moduleType, "type", "job", "module type for --elf")
	fs.IntVar(&virtual.lifecycleABI, "lifecycle-abi", 1, "lifecycle ABI for --elf")
	fs.IntVar(&virtual.minimumHostAPI, "minimum-host-api-size", 20, "minimum host API size for --elf")
	fs.StringVar(&virtual.target, "target", "esp32s3", "firmware target for the virtual catalog")
	fs.IntVar(&virtual.nativeABI, "native-abi", 1, "native module ABI for the virtual catalog")
	fs.BoolVar(&virtual.watch, "watch", false, "rebuild the virtual catalog when its files change")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	if virtual.elf != "" || virtual.packageDir != "" || len(virtual.modules) > 0 {
		if virtual.hostVersion == "" {
			return errors.New("--host-version is required with --elf/--package/--module")
		}
		if virtual.privateKey == "" {
			return errors.New("--private-key is required with --elf/--package/--module")
		}
		virtualCatalog, err := buildVirtualCatalog(virtual)
		if err != nil {
			return err
		}
		fmt.Printf("virtual catalog: %s\n", virtualCatalog.label)
		for _, artifactPath := range virtualCatalog.artifactList {
			fmt.Printf("artifact URL: http://%s%s\n", *addr, artifactPath)
		}
		fmt.Printf("catalog URL: http://%s%s\n", *addr, virtualCatalog.catalogPath)
		var handler http.Handler = virtualCatalog
		if virtual.watch {
			handler = newWatchedCatalog(virtual, virtualCatalog)
			fmt.Println("watching source files for changes")
		}
		return serveHandler(ctx, handler, *addr, *quiet)
	}
	if virtual.watch {
		return errors.New("--watch requires --elf, --package or --module")
	}
	return serveCatalogRoot(ctx, *root, *addr, *quiet)
}

func buildVirtualCatalog(opts virtualCatalogOptions) (*virtualCatalog, error) {
	forms := 0
	if opts.elf != "" {
		forms++
	}
	if opts.packageDir != "" {
		forms++
	}
	if len(opts.modules) > 0 {
		forms++
	}
	if forms != 1 {
		return nil, errors.New("use exactly one of --elf, --package or --module")
	}
	entries, sources, err := virtualEntries(opts)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, errors.New("no modules selected")
	}
	key, err := loadECPrivateKey(opts.privateKey)
	if err != nil {
		return nil, err
	}
	entryData := make([][]byte, 0, len(entries))
	for _, entry := range entries {
		entryData = append(entryData, entry.entry)
	}
	catalogData, err := encodeCatalogModules(entryData, opts.hostVersion, opts.target,
		opts.nativeABI, "")
	if err != nil {
		return nil, err
	}
	sigDER, err := signCatalog(key, catalogData)
	if err != nil {
		return nil, err
	}
	artifacts := make(map[string]virtualArtifact, len(entries))
	for _, entry := range entries {
		info, err := os.Stat(entry.artifactFile)
		if err != nil {
			return nil, fmt.Errorf("artifact %s: %w", entry.artifactFile, err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("artifact %s is not a regular file", entry.artifactFile)
		}
		absolute, err := filepath.Abs(entry.artifactFile)
		if err != nil {
			return nil, err
		}
		urlPath := "/" + path.Join(opts.hostVersion, filepath.ToSlash(entry.artifactRel))
		if _, exists := artifacts[urlPath]; exists {
			return nil, fmt.Errorf("duplicate artifact URL %s", urlPath)
		}
		artifacts[urlPath] = virtualArtifact{path: urlPath, file: absolute, mod: info.ModTime()}
	}
	artifactList := make([]string, 0, len(artifacts))
	for artifactPath := range artifacts {
		artifactList = append(artifactList, artifactPath)
	}
	sort.Strings(artifactList)
	label := fmt.Sprintf("modules=%d host=%s", len(entries), opts.hostVersion)
	if len(entries) == 1 {
		label = fmt.Sprintf("artifact=%s host=%s", entries[0].artifactFile, opts.hostVersion)
	}
	return &virtualCatalog{
		label:        label,
		catalogPath:  "/" + path.Join(opts.hostVersion, "catalog.json"),
		catalog:      catalogData,
		sigPath:      "/" + path.Join(opts.hostVersion, "catalog.sig"),
		sig:          []byte(base64.StdEncoding.EncodeToString(sigDER)),
		sigDERPath:   "/" + path.Join(opts.hostVersion, "catalog.sig.der"),
		sigDER:       sigDER,
		artifacts:    artifacts,
		artifactList: artifactList,
		sources:      sources,
	}, nil
}

func virtualEntries(opts virtualCatalogOptions) ([]virtualEntry, []string, error) {
	if len(opts.modules) > 0 {
		if opts.elf != "" || opts.packageDir != "" {
			return nil, nil, errors.New("use --module only with --host-version/--private-key")
		}
		entries := make([]virtualEntry, 0, len(opts.modules))
		sources := make([]string, 0, len(opts.modules))
		for _, spec := range opts.modules {
			id, version, file, err := parseModuleSpec(spec, opts.version)
			if err != nil {
				return nil, nil, err
			}
			entry, source, err := virtualEntryFromELF(file, id, version, id, opts)
			if err != nil {
				return nil, nil, err
			}
			entries = append(entries, entry)
			sources = append(sources, source)
		}
		return entries, sources, nil
	}
	if opts.packageDir != "" {
		entry, sources, err := virtualEntryFromPackage(opts)
		if err != nil {
			return nil, nil, err
		}
		return []virtualEntry{entry}, sources, nil
	}
	if opts.elf == "" {
		return nil, nil, errors.New("--elf, --package or --module is required")
	}
	entry, source, err := virtualEntryFromELF(opts.elf, opts.id, opts.version, opts.name, opts)
	if err != nil {
		return nil, nil, err
	}
	return []virtualEntry{entry}, []string{source}, nil
}

func parseModuleSpec(spec, defaultVersion string) (string, string, string, error) {
	parts := strings.SplitN(spec, "=", 3)
	switch len(parts) {
	case 2:
		if parts[0] == "" || parts[1] == "" {
			return "", "", "", fmt.Errorf("invalid --module %q (expected id[=version]=path)", spec)
		}
		if defaultVersion == "" {
			return "", "", "", fmt.Errorf("--module %q needs a version: id=version=path", spec)
		}
		return parts[0], defaultVersion, parts[1], nil
	case 3:
		if parts[0] == "" || parts[1] == "" || parts[2] == "" {
			return "", "", "", fmt.Errorf("invalid --module %q (expected id=version=path)", spec)
		}
		return parts[0], parts[1], parts[2], nil
	default:
		return "", "", "", fmt.Errorf("invalid --module %q (expected id[=version]=path)", spec)
	}
}

func virtualEntryFromELF(file, id, version, name string, opts virtualCatalogOptions) (virtualEntry, string, error) {
	if !safeCatalogPart.MatchString(id) || id == "." || id == ".." {
		return virtualEntry{}, "", errors.New("module id must contain only letters, digits, dot, dash or underscore")
	}
	if !safeCatalogPart.MatchString(version) || version == "." || version == ".." {
		return virtualEntry{}, "", errors.New("module version must contain only letters, digits, dot, dash or underscore")
	}
	if name == "" {
		name = id
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return virtualEntry{}, "", fmt.Errorf("read ELF %s: %w", file, err)
	}
	digest := sha256.Sum256(data)
	sha := hex.EncodeToString(digest[:])
	artifactRel := path.Join("job", id, version, sha+".elf")
	entry := map[string]any{
		"type":                  opts.moduleType,
		"id":                    id,
		"name":                  name,
		"version":               version,
		"description":           opts.description,
		"lifecycle_abi":         opts.lifecycleABI,
		"minimum_host_api_size": opts.minimumHostAPI,
		"required_capabilities": []string{},
		"required_services":     []any{},
		"dependencies":          []string{},
		"artifact": map[string]any{
			"path":   artifactRel,
			"size":   len(data),
			"sha256": sha,
		},
	}
	entryData, err := json.Marshal(entry)
	if err != nil {
		return virtualEntry{}, "", err
	}
	return virtualEntry{entry: entryData, artifactRel: artifactRel, artifactFile: file}, file, nil
}

func virtualEntryFromPackage(opts virtualCatalogOptions) (virtualEntry, []string, error) {
	entryPath := filepath.Join(opts.packageDir, "catalog-entry.json")
	entryData, err := os.ReadFile(entryPath)
	if err != nil {
		return virtualEntry{}, nil, fmt.Errorf("read %s: %w", entryPath, err)
	}
	var meta struct {
		Artifact struct {
			Path string `json:"path"`
		} `json:"artifact"`
	}
	if err := json.Unmarshal(entryData, &meta); err != nil {
		return virtualEntry{}, nil, fmt.Errorf("parse %s: %w", entryPath, err)
	}
	artifactRel := filepath.ToSlash(filepath.Clean(filepath.FromSlash(meta.Artifact.Path)))
	if meta.Artifact.Path == "" || filepath.IsAbs(artifactRel) ||
		artifactRel == ".." || strings.HasPrefix(artifactRel, "../") ||
		filepath.IsAbs(meta.Artifact.Path) {
		return virtualEntry{}, nil, fmt.Errorf("unsafe artifact path %q", meta.Artifact.Path)
	}
	artifactFile := filepath.Join(opts.packageDir, filepath.FromSlash(artifactRel))
	return virtualEntry{entry: entryData, artifactRel: artifactRel, artifactFile: artifactFile},
		[]string{entryPath, artifactFile}, nil
}

type watchedCatalog struct {
	mu      sync.Mutex
	opts    virtualCatalogOptions
	current *virtualCatalog
	stamp   string
}

func newWatchedCatalog(opts virtualCatalogOptions, initial *virtualCatalog) *watchedCatalog {
	return &watchedCatalog{opts: opts, current: initial, stamp: sourceStamp(initial.sources)}
}

func (w *watchedCatalog) ServeHTTP(rw http.ResponseWriter, request *http.Request) {
	w.mu.Lock()
	stamp := sourceStamp(w.current.sources)
	if stamp != w.stamp {
		next, err := buildVirtualCatalog(w.opts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "solar: reload failed: %v\n", err)
		} else {
			w.current = next
			w.stamp = sourceStamp(next.sources)
		}
	}
	current := w.current
	w.mu.Unlock()
	current.ServeHTTP(rw, request)
}

func sourceStamp(paths []string) string {
	var builder strings.Builder
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			builder.WriteString(path)
			builder.WriteString(":missing;")
			continue
		}
		fmt.Fprintf(&builder, "%s:%d:%d;", path, info.Size(), info.ModTime().UnixNano())
	}
	return builder.String()
}

func (v *virtualCatalog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	requestPath := path.Clean("/" + r.URL.Path)
	switch requestPath {
	case v.catalogPath:
		writeMemory(w, r, v.catalog, "application/json")
	case v.sigPath:
		writeMemory(w, r, v.sig, "text/plain; charset=utf-8")
	case v.sigDERPath:
		writeMemory(w, r, v.sigDER, "application/octet-stream")
	default:
		artifact, ok := v.artifacts[requestPath]
		if !ok {
			http.NotFound(w, r)
			return
		}
		file, err := os.Open(artifact.file)
		if err != nil {
			http.Error(w, "artifact unavailable", http.StatusInternalServerError)
			return
		}
		defer file.Close()
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/octet-stream")
		http.ServeContent(w, r, filepath.Base(artifact.file), artifact.mod, file)
	}
}

func writeMemory(w http.ResponseWriter, r *http.Request, data []byte, contentType string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(data)
}

func serveCatalogRoot(ctx context.Context, root, addr string, quiet bool) error {
	info, err := os.Stat(root)
	if err != nil {
		return fmt.Errorf("catalog root: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("catalog root %s is not a directory", root)
	}
	absolute, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	fileServer := http.FileServer(http.Dir(absolute))
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		fileServer.ServeHTTP(w, r)
	})
	fmt.Printf("catalog URL: http://%s\n", addr)
	return serveHandler(ctx, handler, addr, quiet)
}

func serveHandler(ctx context.Context, handler http.Handler, addr string, quiet bool) error {
	if !quiet {
		next := handler
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			recorder := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
			next.ServeHTTP(recorder, r)
			fmt.Fprintf(os.Stderr, "%s %s %d %s\n", r.Method, r.URL.Path,
				recorder.status, time.Since(start).Round(time.Millisecond))
		})
	}
	server := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	fmt.Printf("serving at http://%s\n", addr)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}
