package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestInitializeAndToolListFlow(t *testing.T) {
	input := bytes.NewBufferString("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n")
	var output bytes.Buffer
	s := Server{In: input, Out: &output, Log: &bytes.Buffer{}}
	if err := s.Serve(context.Background()); err != nil {
		t.Fatal(err)
	}
	raw := output.String()
	if !strings.Contains(raw, "ares.assessment.start") || !strings.Contains(raw, "ares.assessment.report") {
		t.Fatalf("autonomous assessment tools missing: %s", raw)
	}
	dec := json.NewDecoder(&output)
	for i := 0; i < 2; i++ {
		var r map[string]any
		if err := dec.Decode(&r); err != nil {
			t.Fatal(err)
		}
		if r["jsonrpc"] != "2.0" || r["result"] == nil {
			t.Fatalf("invalid MCP response: %#v", r)
		}
	}
}
func TestMalformedRequestReturnsProtocolError(t *testing.T) {
	var output bytes.Buffer
	s := Server{In: bytes.NewBufferString("not-json\n"), Out: &output}
	if err := s.Serve(context.Background()); err != nil {
		t.Fatal(err)
	}
	var r map[string]any
	if err := json.Unmarshal(output.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if r["error"] == nil {
		t.Fatalf("missing protocol error: %#v", r)
	}
}
