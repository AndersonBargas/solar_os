package main

import (
	"encoding/base64"
	"testing"
)

func TestDecodeTunnelToken(t *testing.T) {
	id := "dbda25f3-43b6-467b-b7ba-325d3c567ef8"
	token := base64.StdEncoding.EncodeToString([]byte(`{"a":"account","t":"` + id + `","s":"secret"}`))
	got, err := decodeTunnelToken([]byte(token + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got != id {
		t.Fatalf("got %q, want %q", got, id)
	}
}

func TestExtractTunnelID(t *testing.T) {
	id := "dbda25f3-43b6-467b-b7ba-325d3c567ef8"
	if got := extractTunnelID(id + ".cfargotunnel.com."); got != id {
		t.Fatalf("got %q, want %q", got, id)
	}
	if got := extractTunnelID("sol.example.com."); got != "" {
		t.Fatalf("unexpected ID %q", got)
	}
}
