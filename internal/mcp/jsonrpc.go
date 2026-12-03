// jsonrpc.go reads just enough of an MCP request to find a tools/call: the method, the id, the tool
// name and the arguments. It exists because the checker must see the call exactly as the upstream
// server will, so it refuses anything two JSON parsers could read differently.
//
// Parser differentials are the attack: Go's encoding/json matches struct fields case-insensitively
// and keeps the LAST duplicate key, while another server may be case-sensitive or keep the first.
// {"method":"tools/list","Method":"tools/call"} must not reach a server as a call the checker read
// as a list. So keys are matched exactly, any duplicate key at the levels we read is refused, and a
// batch (a JSON array, dropped from MCP in 2025-06-18) is refused. The body itself is forwarded
// byte for byte (no mutation).

package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
)

// Msg is what the checker reads from one JSON-RPC message.
type Msg struct {
	Method string          // "" for a response or an unparsable method
	ID     json.RawMessage // compacted; nil for a notification
	Tool   string          // params.name, tools/call only
	Args   json.RawMessage // params.arguments, tools/call only; "{}" when absent
}

// IsCall reports whether this message is a tools/call request.
func (m *Msg) IsCall() bool { return m.Method == "tools/call" }

// ErrBatch: a JSON-RPC batch is refused (MCP 2025-06-18 removed batching; a batch would let one call
// hide among others).
var ErrBatch = errors.New("JSON-RPC batches are refused")

// foldKey maps a key to one representative of its Unicode simple-fold class, so "method", "Method"
// and "METHOD" (and "s"/"ſ", "k"/the Kelvin sign) compare equal: Go's encoding/json matches struct
// fields this way, so a Go server would read either spelling as the same field.
func foldKey(k string) string {
	var b strings.Builder
	for _, r := range k {
		m := r
		for x := unicode.SimpleFold(r); x != r; x = unicode.SimpleFold(x) {
			if x < m {
				m = x
			}
		}
		b.WriteRune(m)
	}
	return b.String()
}

// objectKeys decodes a JSON object into exact-key raw values. A key that folds to one of known but
// is not spelled exactly like it is refused ({"Method":...} must not be "no method" to us and
// "tools/call" to a case-insensitive server). Duplicates are caught by noDupKeys.
func objectKeys(b []byte, known ...string) (map[string]json.RawMessage, error) {
	kf := map[string]string{}
	for _, k := range known {
		kf[foldKey(k)] = k
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := t.(json.Delim); !ok || d != '{' {
		return nil, errors.New("not a JSON object")
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		k := t.(string) // object keys are always strings
		if want, ok := kf[foldKey(k)]; ok && want != k {
			return nil, fmt.Errorf("a key is not spelled %q", want) // never the key itself: it may be data
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		if _, dup := out[k]; dup {
			return nil, errors.New("duplicate key")
		}
		out[k] = v
	}
	if _, err := dec.Token(); err != nil { // the closing '}'
		return nil, err
	}
	if _, err := dec.Token(); err == nil {
		return nil, errors.New("trailing data after the JSON object")
	}
	return out, nil
}

// noDupKeys walks the whole document and refuses a duplicate key in any object, at any depth: the
// arguments go both to the policy server and to the upstream server, and the two must read the same
// values.
func noDupKeys(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	type frame struct {
		obj    bool
		keys   map[string]bool
		expKey bool
	}
	var st []*frame
	for {
		t, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) && len(st) == 0 {
				return nil
			}
			return err
		}
		var top *frame
		if len(st) > 0 {
			top = st[len(st)-1]
		}
		if top != nil && top.obj && top.expKey {
			if d, ok := t.(json.Delim); ok && d == '}' {
				st = st[:len(st)-1]
				continue
			}
			k := foldKey(t.(string))
			if top.keys[k] {
				return errors.New("duplicate key (Unicode case-folded)")
			}
			top.keys[k] = true
			top.expKey = false
			continue
		}
		switch d, _ := t.(json.Delim); d {
		case '{':
			if top != nil && top.obj {
				top.expKey = true
			}
			st = append(st, &frame{obj: true, keys: map[string]bool{}, expKey: true})
		case '[':
			if top != nil && top.obj {
				top.expKey = true
			}
			st = append(st, &frame{})
		case ']':
			st = st[:len(st)-1]
		default: // a scalar value
			if top != nil && top.obj {
				top.expKey = true
			}
		}
	}
}

// ParseMsg reads one request body. An error means the body must not be forwarded.
func ParseMsg(body []byte) (*Msg, error) {
	t := bytes.TrimLeft(body, " \t\r\n")
	if len(t) > 0 && t[0] == '[' {
		return nil, ErrBatch
	}
	if err := noDupKeys(body); err != nil {
		return nil, err
	}
	top, err := objectKeys(body, "jsonrpc", "method", "id", "params", "result", "error")
	if err != nil {
		return nil, err
	}
	m := &Msg{}
	if raw, ok := top["method"]; ok {
		if err := json.Unmarshal(raw, &m.Method); err != nil {
			return nil, errors.New("method is not a string")
		}
	}
	if raw, ok := top["id"]; ok {
		var c bytes.Buffer
		if err := json.Compact(&c, raw); err != nil {
			return nil, err
		}
		m.ID = c.Bytes()
	}
	if !m.IsCall() {
		return m, nil
	}
	raw, ok := top["params"]
	if !ok {
		return nil, errors.New("tools/call without params")
	}
	params, err := objectKeys(raw, "name", "arguments", "_meta")
	if err != nil {
		return nil, fmt.Errorf("params: %w", err)
	}
	if err := json.Unmarshal(params["name"], &m.Tool); err != nil || m.Tool == "" {
		return nil, errors.New("tools/call params.name is not a non-empty string")
	}
	m.Args = json.RawMessage("{}")
	if a, ok := params["arguments"]; ok && string(bytes.TrimSpace(a)) != "null" {
		if _, err := objectKeys(a); err != nil {
			return nil, fmt.Errorf("params.arguments: %w", err)
		}
		m.Args = a
	}
	return m, nil
}

// rpcError is a JSON-RPC error response for id (null when the request had none).
func rpcError(id json.RawMessage, code int, msg string) []byte {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	b, _ := json.Marshal(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}{JSONRPC: "2.0", ID: id, Error: struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}{code, msg}})
	return b
}

// outcome reads a JSON-RPC response for id: "ok", "tool-error" (result.isError) or "rpc-error".
// found is false if the message is not the response to id.
func outcome(b []byte, id json.RawMessage) (result string, found bool) {
	top, err := objectKeys(b)
	if err != nil {
		return "", false
	}
	var c bytes.Buffer
	if json.Compact(&c, top["id"]) != nil || !bytes.Equal(c.Bytes(), id) {
		return "", false
	}
	if _, ok := top["error"]; ok {
		return "rpc-error", true
	}
	var r struct {
		IsError bool `json:"isError"`
	}
	if json.Unmarshal(top["result"], &r) == nil && r.IsError {
		return "tool-error", true
	}
	return "ok", true
}
