package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
)

// Minimal MCP (JSON-RPC 2.0 over newline-delimited stdio) server.

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

var supportedProtocols = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

const serverInstructions = `SSH tools backed by a persistent daemon: connections, shells, SFTP and port forwards stay alive between tool calls (and between chats) until disconnected.
- Start with ssh_list to see what is already connected; reuse an existing ssh_session instead of reconnecting.
- ssh_connect is idempotent for the same ssh_session + host. Pick a short, unique ssh_session name per chat/task (e.g. "gx10-build").
- host accepts aliases from ~/.ssh/config, "user@host:port", and jump hosts via jump_host.
- Use ssh_exec for one-shot commands; use ssh_shell_* for interactive programs or state that must persist (cd, env, REPLs, sudo -i).
- Dropped connections are re-established automatically on next use (shells are lost on reconnect; forwards are restored).`

type stdioServer struct {
	cfg   Config
	out   *bufio.Writer
	outMu sync.Mutex
	wg    sync.WaitGroup

	ensureOnce    sync.Once
	ensureErr     error
	daemonVersion string
}

func runStdio(cfg Config) error {
	s := &stdioServer{cfg: cfg, out: bufio.NewWriter(os.Stdout)}
	r := bufio.NewReaderSize(os.Stdin, 1<<20)
	for {
		line, err := r.ReadBytes('\n')
		line = bytes.TrimSpace(line)
		if len(line) > 0 {
			s.handleLine(line)
		}
		if err != nil {
			s.wg.Wait()
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func (s *stdioServer) send(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	s.outMu.Lock()
	defer s.outMu.Unlock()
	_, _ = s.out.Write(b)
	_ = s.out.WriteByte('\n')
	_ = s.out.Flush()
}

func (s *stdioServer) handleLine(line []byte) {
	if line[0] == '[' { // JSON-RPC batch (2025-03-26)
		var batch []rpcMessage
		if err := json.Unmarshal(line, &batch); err != nil {
			s.send(rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32700, "parse error"}})
			return
		}
		for _, m := range batch {
			s.dispatch(m)
		}
		return
	}
	var m rpcMessage
	if err := json.Unmarshal(line, &m); err != nil {
		s.send(rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32700, "parse error"}})
		return
	}
	s.dispatch(m)
}

func (s *stdioServer) dispatch(m rpcMessage) {
	if m.Method == "" { // a response to something we never send; ignore
		return
	}
	isNotification := len(m.ID) == 0 || string(m.ID) == "null"
	switch m.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(m.Params, &p)
		pv := supportedProtocols[1]
		for _, v := range supportedProtocols {
			if v == p.ProtocolVersion {
				pv = v
			}
		}
		s.reply(m.ID, map[string]any{
			"protocolVersion": pv,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "sshmcp", "version": version},
			"instructions":    serverInstructions,
		})
	case "ping":
		s.reply(m.ID, map[string]any{})
	case "tools/list":
		s.reply(m.ID, map[string]any{"tools": toolList()})
	case "tools/call":
		// Tool calls can be long-running; handle them concurrently.
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.reply(m.ID, s.callTool(m.Params))
		}()
	case "resources/list":
		s.reply(m.ID, map[string]any{"resources": []any{}})
	case "prompts/list":
		s.reply(m.ID, map[string]any{"prompts": []any{}})
	default:
		if isNotification { // notifications/initialized, notifications/cancelled, ...
			return
		}
		s.send(rpcResponse{JSONRPC: "2.0", ID: m.ID, Error: &rpcError{-32601, "method not found: " + m.Method}})
	}
}

func (s *stdioServer) reply(id json.RawMessage, result any) {
	if len(id) == 0 {
		return
	}
	s.send(rpcResponse{JSONRPC: "2.0", ID: id, Result: result})
}

func toolResult(content []string, isErr bool) map[string]any {
	items := make([]map[string]any, 0, len(content))
	for _, c := range content {
		items = append(items, map[string]any{"type": "text", "text": c})
	}
	return map[string]any{"content": items, "isError": isErr}
}

func (s *stdioServer) callTool(params json.RawMessage) map[string]any {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return toolResult([]string{"invalid tools/call params: " + err.Error()}, true)
	}
	if !knownTool(p.Name) {
		return toolResult([]string{"unknown tool: " + p.Name}, true)
	}
	if len(p.Arguments) == 0 || string(p.Arguments) == "null" {
		p.Arguments = json.RawMessage("{}")
	}
	// First call in this process: make sure a daemon of our version is up
	// (also replaces an outdated daemon that holds no sessions).
	// [2026-12-01 21:31 UTC] OLD — also remember the daemon version so a mismatch can be reported. Safe to delete this commented block:
	// 	s.ensureOnce.Do(func() { s.ensureErr = ensureDaemon(s.cfg) })
	// 	if s.ensureErr != nil {
	// 		return toolResult([]string{"could not start sshmcp daemon: " + s.ensureErr.Error()}, true)
	// 	}
	s.ensureOnce.Do(func() {
		s.ensureErr = ensureDaemon(s.cfg)
		if s.ensureErr == nil {
			if p, err := pingDaemon(s.cfg); err == nil {
				s.daemonVersion = p.Version
			}
		}
	})
	if s.ensureErr != nil {
		return toolResult([]string{"could not start sshmcp daemon: " + s.ensureErr.Error()}, true)
	}
	resp, err := callDaemon(s.cfg, p.Name, p.Arguments, 0)
	if err != nil && errors.As(err, new(errDial)) { // daemon died since; respawn once
		if e := ensureDaemon(s.cfg); e != nil {
			return toolResult([]string{"could not start sshmcp daemon: " + e.Error()}, true)
		}
		resp, err = callDaemon(s.cfg, p.Name, p.Arguments, 0)
	}
	// [2026-12-01 21:31 UTC] OLD — append a note when the running daemon is a different version. Safe to delete this commented block:
	// 	if err != nil {
	// 		return toolResult([]string{err.Error()}, true)
	// 	}
	// 	return toolResult(resp.Content, resp.IsError)
	// }
	if err != nil {
		return toolResult([]string{err.Error()}, true)
	}
	if s.daemonVersion != "" && s.daemonVersion != version {
		resp.Content = append(resp.Content, fmt.Sprintf("note: the running sshmcp daemon is %s but this binary is %s; it is replaced automatically once it has no sessions, or now with: sshmcp stop", s.daemonVersion, version))
	}
	return toolResult(resp.Content, resp.IsError)
}
