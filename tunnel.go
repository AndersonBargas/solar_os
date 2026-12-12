package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

type tunnelReport struct {
	Hostname      string `json:"hostname"`
	URL           string `json:"url"`
	TokenTunnelID string `json:"token_tunnel_id,omitempty"`
	ExpectedID    string `json:"expected_tunnel_id,omitempty"`
	DNSCNAME      string `json:"dns_cname,omitempty"`
	DNSTunnelID   string `json:"dns_tunnel_id,omitempty"`
	TunnelMatch   *bool  `json:"tunnel_match,omitempty"`
	HTTPStatus    int    `json:"http_status"`
	LatencyMS     int64  `json:"latency_ms"`
	Server        string `json:"server,omitempty"`
	CFRay         string `json:"cf_ray,omitempty"`
	OK            bool   `json:"ok"`
	Error         string `json:"error,omitempty"`
}

var tunnelIDPattern = regexp.MustCompile(`([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})`)

func cmdTunnel(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("tunnel: expected check")
	}
	switch args[0] {
	case "check":
		return tunnelCheck(ctx, args[1:])
	case "-h", "--help", "help":
		fmt.Fprintln(os.Stdout, `solar tunnel - Cloudflare Tunnel diagnostics

  solar tunnel check <hostname> [--token-file /flash/cf.token] [--tunnel-id UUID]`)
		return nil
	default:
		return fmt.Errorf("tunnel: unknown subcommand %q", args[0])
	}
}

func tunnelCheck(ctx context.Context, args []string) error {
	var hostnameArg string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		hostnameArg = args[0]
		args = args[1:]
	}
	fs := flag.NewFlagSet("solar tunnel check", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	tokenFile := fs.String("token-file", "", "Cloudflare tunnel token file (never printed)")
	expectedID := fs.String("tunnel-id", "", "expected tunnel UUID")
	timeout := fs.Duration("timeout", 10*time.Second, "HTTP timeout")
	path := fs.String("path", "/", "HTTP path to check")
	jsonOut := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if hostnameArg == "" {
		if fs.NArg() != 1 {
			return errors.New("usage: solar tunnel check <hostname>")
		}
		hostnameArg = fs.Arg(0)
	}
	hostname := strings.TrimSpace(hostnameArg)
	hostname = strings.TrimPrefix(hostname, "https://")
	hostname = strings.TrimPrefix(hostname, "http://")
	hostname = strings.TrimSuffix(hostname, "/")
	if hostname == "" {
		return errors.New("hostname is required")
	}
	checkPath := *path
	if !strings.HasPrefix(checkPath, "/") {
		checkPath = "/" + checkPath
	}
	target := "https://" + hostname + checkPath
	report := tunnelReport{
		Hostname:   hostname,
		URL:        target,
		ExpectedID: strings.TrimSpace(*expectedID),
	}

	if *tokenFile != "" {
		data, err := os.ReadFile(*tokenFile)
		if err != nil {
			return fmt.Errorf("read token file: %w", err)
		}
		id, err := decodeTunnelToken(data)
		if err != nil {
			return err
		}
		report.TokenTunnelID = id
	}
	checkCtx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	cname, err := net.DefaultResolver.LookupCNAME(checkCtx, hostname)
	if err == nil {
		report.DNSCNAME = strings.TrimSuffix(cname, ".")
		report.DNSTunnelID = extractTunnelID(report.DNSCNAME)
	}

	client := &http.Client{Timeout: *timeout}
	request, err := http.NewRequestWithContext(checkCtx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	request.Header.Set("User-Agent", "solar/"+version)
	start := time.Now()
	response, err := client.Do(request)
	report.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		report.Error = err.Error()
		report.OK = false
	} else {
		report.HTTPStatus = response.StatusCode
		report.Server = response.Header.Get("server")
		report.CFRay = response.Header.Get("cf-ray")
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		response.Body.Close()
		report.OK = response.StatusCode >= 200 && response.StatusCode < 400
		if !report.OK && report.Error == "" {
			report.Error = response.Status
		}
	}
	if report.ExpectedID != "" && report.TokenTunnelID != "" &&
		!strings.EqualFold(report.ExpectedID, report.TokenTunnelID) {
		report.OK = false
		report.Error = "token tunnel ID does not match --tunnel-id"
	}
	if report.DNSTunnelID != "" && report.TokenTunnelID != "" {
		match := strings.EqualFold(report.DNSTunnelID, report.TokenTunnelID)
		report.TunnelMatch = &match
		if !match {
			report.OK = false
			if report.Error == "" {
				report.Error = "DNS CNAME tunnel does not match token tunnel"
			}
		}
	} else if report.ExpectedID != "" && report.TokenTunnelID != "" &&
		!strings.EqualFold(report.ExpectedID, report.TokenTunnelID) {
		report.OK = false
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return err
		}
	} else {
		fmt.Printf("hostname:     %s\n", report.Hostname)
		if report.TokenTunnelID != "" {
			fmt.Printf("token tunnel: %s\n", report.TokenTunnelID)
		}
		if report.ExpectedID != "" {
			fmt.Printf("expected:     %s\n", report.ExpectedID)
		}
		if report.DNSCNAME != "" {
			fmt.Printf("dns cname:    %s\n", report.DNSCNAME)
		}
		if report.DNSTunnelID != "" {
			fmt.Printf("dns tunnel:   %s\n", report.DNSTunnelID)
		}
		if report.TunnelMatch != nil {
			fmt.Printf("tunnel match: %t\n", *report.TunnelMatch)
		}
		fmt.Printf("http:         %d in %d ms server=%s cf-ray=%s\n",
			report.HTTPStatus, report.LatencyMS, report.Server, report.CFRay)
		if report.OK {
			fmt.Println("result:       ok")
		} else {
			fmt.Printf("result:       FAIL: %s\n", report.Error)
		}
	}
	if !report.OK {
		if report.Error == "" {
			report.Error = "check failed"
		}
		return errors.New(report.Error)
	}
	return nil
}

func decodeTunnelToken(data []byte) (string, error) {
	text := strings.TrimSpace(string(data))
	if text == "" {
		return "", errors.New("token file is empty")
	}
	decoded, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(text)
	}
	if err != nil {
		return "", fmt.Errorf("decode token: %w", err)
	}
	var payload struct {
		TunnelID string `json:"t"`
	}
	if err := json.Unmarshal(decoded, &payload); err != nil {
		return "", fmt.Errorf("parse token JSON: %w", err)
	}
	if tunnelIDPattern.FindString(payload.TunnelID) == "" {
		return "", errors.New("token has no valid tunnel ID")
	}
	return payload.TunnelID, nil
}

func extractTunnelID(cname string) string {
	if !strings.Contains(cname, "cfargotunnel.com") {
		return ""
	}
	return tunnelIDPattern.FindString(cname)
}
