#!/usr/bin/env python3
"""Helpers for the request-smuggling and parser-differential harness.

The module holds the reference upstream programs, the raw HTTP/1.1 and HTTP/2
clients, and the pure classification and comparison functions. Only
documentation hosts (`.example`) and documentation addresses are used; nothing
contacts a live target.
"""
import base64
import json
import re
import socket
import ssl
import struct
import time

GROUPS = ("framing", "http2_downgrade", "field")
OUTCOMES = ("rejected", "normalised", "differential")
HOSTS = {
    "go": "go.framing.example",
    "node": "node.framing.example",
    "nginx": "nginx.framing.example",
}
SERVICES = ("go", "node", "nginx")
GUARD_BODY_MARKER = "ambiguous request framing declined"

GO_UPSTREAM_MODULE = "module framingecho\n\ngo 1.26\n"

GO_UPSTREAM = r'''package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
)

type receipt struct {
	Via              string              `json:"via"`
	Case             string              `json:"case"`
	Method           string              `json:"method"`
	RequestURI       string              `json:"request_uri"`
	Proto            string              `json:"proto"`
	Host             string              `json:"host"`
	ContentType      string              `json:"content_type"`
	TransferEncoding []string            `json:"transfer_encoding"`
	ContentLength    int64               `json:"content_length"`
	RawQuery         string              `json:"raw_query"`
	Path             string              `json:"path"`
	QueryError       bool                `json:"query_error"`
	Query            map[string][]string `json:"query"`
	BodyB64          string              `json:"body_b64"`
	FormError        bool                `json:"form_error"`
	Form             map[string][]string `json:"form"`
	JSONValid        bool                `json:"json_valid"`
	JSONError        string              `json:"json_error"`
	JSONValue        any                 `json:"json_value"`
	MultipartError   string              `json:"multipart_error"`
	MultipartFields  []map[string]string `json:"multipart_fields"`
	Headers          map[string][]string `json:"headers"`
}

var (
	mu       sync.Mutex
	receipts = []receipt{}
)

func expand(values url.Values) map[string][]string {
	out := map[string][]string{}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out[k] = append([]string(nil), values[k]...)
	}
	return out
}

func parseMultipart(body []byte, contentType string) ([]map[string]string, string) {
	if strings.TrimSpace(contentType) == "" {
		return nil, ""
	}
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(contentType)), "multipart/") {
			return nil, err.Error()
		}
		return nil, ""
	}
	if !strings.HasPrefix(mediaType, "multipart/") {
		return nil, ""
	}
	boundary := params["boundary"]
	if boundary == "" {
		return nil, "no multipart boundary param in Content-Type"
	}
	reader := multipart.NewReader(bytes.NewReader(body), boundary)
	out := []map[string]string{}
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return out, err.Error()
		}
		value, err := io.ReadAll(io.LimitReader(part, 4096))
		if err != nil {
			return out, err.Error()
		}
		out = append(out, map[string]string{
			"name":      part.FormName(),
			"filename":  part.FileName(),
			"value_b64": base64.StdEncoding.EncodeToString(value),
		})
		if err := part.Close(); err != nil {
			return out, err.Error()
		}
	}
	return out, ""
}

func buildReceipt(r *http.Request) receipt {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		body = nil
	}
	query, queryErr := url.ParseQuery(r.URL.RawQuery)
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	form := map[string][]string{}
	formErr := false
	if mediaType == "application/x-www-form-urlencoded" {
		values, err := url.ParseQuery(string(body))
		form = expand(values)
		formErr = err != nil
	}
	jsonValue := any(nil)
	jsonValid := false
	jsonError := ""
	if mediaType == "application/json" || strings.HasSuffix(mediaType, "+json") {
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.UseNumber()
		if err := decoder.Decode(&jsonValue); err != nil {
			jsonError = "invalid JSON"
		} else {
			jsonValid = true
		}
	}
	fields, multipartErr := parseMultipart(body, r.Header.Get("Content-Type"))
	headers := map[string][]string{}
	for k, v := range r.Header {
		headers[strings.ToLower(k)] = append([]string(nil), v...)
	}
	return receipt{
		Via:              r.Header.Get("X-Upstream-Via"),
		Case:             r.Header.Get("X-Case-Id"),
		Method:           r.Method,
		RequestURI:       r.RequestURI,
		Proto:            r.Proto,
		Host:             r.Host,
		ContentType:      r.Header.Get("Content-Type"),
		TransferEncoding: append([]string(nil), r.TransferEncoding...),
		ContentLength:    r.ContentLength,
		RawQuery:         r.URL.RawQuery,
		Path:             r.URL.Path,
		QueryError:       queryErr != nil,
		Query:            expand(query),
		BodyB64:          base64.StdEncoding.EncodeToString(body),
		FormError:        formErr,
		Form:             form,
		JSONValid:        jsonValid,
		JSONError:        jsonError,
		JSONValue:        jsonValue,
		MultipartError:   multipartErr,
		MultipartFields:  fields,
		Headers:          headers,
	}
}

func handleWithVia(defaultVia string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/__control/reset":
			mu.Lock()
			receipts = []receipt{}
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case "/__control/ping":
			_, _ = io.WriteString(w, "ok")
		case "/__control/receipts":
			mu.Lock()
			copied := append([]receipt(nil), receipts...)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(copied); err != nil {
				http.Error(w, "encode", http.StatusInternalServerError)
			}
		default:
			entry := buildReceipt(r)
			if defaultVia != "" {
				entry.Via = defaultVia
			}
			mu.Lock()
			receipts = append(receipts, entry)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(entry); err != nil {
				http.Error(w, "encode", http.StatusInternalServerError)
			}
		}
	}
}

func main() {
	go func() {
		server := &http.Server{Addr: "0.0.0.0:8002", Handler: handleWithVia("direct")}
		if err := server.ListenAndServe(); err != nil {
			panic(err)
		}
	}()
	server := &http.Server{Addr: "0.0.0.0:8000", Handler: handleWithVia("")}
	if err := server.ListenAndServe(); err != nil {
		panic(err)
	}
}
'''

NODE_UPSTREAM = r'''const http = require('http');
const crypto = require('crypto');

const receipts = [];

function mediaTypeAndParams(header) {
  const parts = [];
  let current = '';
  let quoted = false;
  for (let i = 0; i < header.length; i++) {
    const ch = header[i];
    if (ch === '"') { quoted = !quoted; current += ch; continue; }
    if (ch === ';' && !quoted) { parts.push(current); current = ''; continue; }
    current += ch;
  }
  parts.push(current);
  const type = parts[0].trim().toLowerCase();
  const params = {};
  for (const part of parts.slice(1)) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    const name = part.slice(0, eq).trim().toLowerCase();
    let value = part.slice(eq + 1).trim();
    if (value.startsWith('"') && value.endsWith('"')) value = value.slice(1, -1);
    params[name] = value;
  }
  return { type, params };
}

function groupParams(params) {
  const grouped = {};
  for (const [key, value] of params) {
    if (!(key in grouped)) grouped[key] = [];
    grouped[key].push(value);
  }
  const sorted = {};
  for (const key of Object.keys(grouped).sort()) sorted[key] = grouped[key];
  return sorted;
}

function parseMultipart(body, contentType) {
  const { type, params } = mediaTypeAndParams(contentType);
  if (!type.startsWith('multipart/')) return { fields: [], error: '' };
  if (!params.boundary) return { fields: [], error: 'no multipart boundary param in Content-Type' };
  const delimiter = Buffer.from('--' + params.boundary, 'latin1');
  const fields = [];
  let start = body.indexOf(delimiter);
  if (start < 0) return { fields: [], error: 'boundary not found' };
  while (start >= 0) {
    let cursor = start + delimiter.length;
    if (body.slice(cursor, cursor + 2).toString('latin1') === '--') break;
    if (body.slice(cursor, cursor + 2).toString('latin1') === '\r\n') cursor += 2;
    else if (body[cursor] === 0x0a) cursor += 1;
    const next = body.indexOf(delimiter, cursor);
    if (next < 0) return { fields, error: 'missing closing boundary' };
    let part = body.slice(cursor, next);
    if (part.slice(-2).toString('latin1') === '\r\n') part = part.slice(0, -2);
    else if (part.slice(-1).toString('latin1') === '\n') part = part.slice(0, -1);
    let headerEnd = part.indexOf(Buffer.from('\r\n\r\n', 'latin1'));
    let sepLength = 4;
    if (headerEnd < 0) { headerEnd = part.indexOf(Buffer.from('\n\n', 'latin1')); sepLength = 2; }
    let headers = '';
    let value = part;
    if (headerEnd >= 0) {
      headers = part.slice(0, headerEnd).toString('latin1');
      value = part.slice(headerEnd + sepLength);
    }
    let name = '';
    let filename = '';
    for (const line of headers.split(/\r?\n/)) {
      const idx = line.toLowerCase().indexOf('content-disposition:');
      if (idx < 0) continue;
      const disposition = line.slice(idx + 'content-disposition:'.length);
      const nameMatch = /(?:^|;)\s*name="?([^";]*)"?/i.exec(disposition);
      if (nameMatch) name = nameMatch[1];
      const fileMatch = /(?:^|;)\s*filename="?([^";]*)"?/i.exec(disposition);
      if (fileMatch) filename = fileMatch[1];
    }
    fields.push({ name, filename, value_b64: value.toString('base64') });
    start = next;
  }
  return { fields, error: '' };
}

function parseJson(body) {
  try {
    const value = JSON.parse(body.toString('utf8'));
    return { valid: true, value, error: '' };
  } catch (err) {
    return { valid: false, value: null, error: 'invalid JSON' };
  }
}

function buildReceipt(req, body) {
  const rawUrl = req.url || '';
  const question = rawUrl.indexOf('?');
  const rawQuery = question >= 0 ? rawUrl.slice(question + 1) : '';
  let path = rawUrl;
  if (question >= 0) path = rawUrl.slice(0, question);
  try { path = decodeURIComponent(path); } catch (err) { /* keep raw path when decoding fails */ }
  const { type } = mediaTypeAndParams(req.headers['content-type'] || '');
  let query = {};
  let queryError = false;
  try {
    query = groupParams(new URLSearchParams(rawQuery));
  } catch (err) {
    queryError = true;
  }
  let form = {};
  let formError = false;
  if (type === 'application/x-www-form-urlencoded') {
    try {
      form = groupParams(new URLSearchParams(body.toString('utf8')));
    } catch (err) {
      formError = true;
    }
  }
  let jsonResult = { valid: false, value: null, error: '' };
  if (type === 'application/json' || type.endsWith('+json')) jsonResult = parseJson(body);
  let multipartResult = { fields: [], error: '' };
  if (type.startsWith('multipart/')) multipartResult = parseMultipart(body, req.headers['content-type'] || '');
  const headers = {};
  for (const [key, value] of Object.entries(req.headers)) {
    headers[key.toLowerCase()] = Array.isArray(value) ? value : [value];
  }
  return {
    via: req.headers['x-upstream-via'] || '',
    case: req.headers['x-case-id'] || '',
    method: req.method,
    request_uri: rawUrl,
    proto: 'HTTP/' + req.httpVersion,
    host: req.headers.host || '',
    content_type: req.headers['content-type'] || '',
    transfer_encoding: req.headers['transfer-encoding'] ? [req.headers['transfer-encoding']] : [],
    content_length: req.headers['content-length'] === undefined ? -1 : Number(req.headers['content-length']),
    raw_query: rawQuery,
    path: path,
    query_error: queryError,
    query,
    body_b64: body.toString('base64'),
    form_error: formError,
    form,
    json_valid: jsonResult.valid,
    json_error: jsonResult.error,
    json_value: jsonResult.value,
    multipart_error: multipartResult.error,
    multipart_fields: multipartResult.fields,
    headers,
  };
}

const server = http.createServer((req, res) => {
  if (req.url === '/__control/reset' && req.method === 'POST') {
    receipts.length = 0;
    res.writeHead(204);
    res.end();
    return;
  }
  if (req.url === '/__control/ping') {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('ok');
    return;
  }
  if (req.url === '/__control/receipts') {
    const payload = JSON.stringify(receipts);
    res.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) });
    res.end(payload);
    return;
  }
  const chunks = [];
  req.on('data', (chunk) => chunks.push(chunk));
  req.on('end', () => {
    const body = Buffer.concat(chunks);
    const entry = buildReceipt(req, body);
    receipts.push(entry);
    const payload = JSON.stringify(entry);
    res.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) });
    res.end(payload);
  });
});

server.on('clientError', (err, socket) => {
  if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
});

server.listen(8001, '0.0.0.0');
'''

NGINX_CONF = r'''worker_processes 1;
pid /tmp/nginx.pid;
error_log /dev/stderr warn;
events { worker_connections 1024; }
http {
  log_format json escape=json '{"upstream":"nginx","event":"receipt","case":"$http_x_case_id","method":"$request_method","protocol":"$server_protocol","request_uri":"$request_uri","uri":"$uri","args":"$args","host":"$host","content_length":"$content_length","content_type":"$content_type","transfer_encoding":"$http_transfer_encoding","status":"$status","body":"$request_body"}';
  access_log /dev/stdout json;
  client_body_temp_path /tmp/client_temp;
  proxy_temp_path /tmp/proxy_temp;
  fastcgi_temp_path /tmp/fastcgi_temp;
  uwsgi_temp_path /tmp/uwsgi_temp;
  scgi_temp_path /tmp/scgi_temp;
  client_body_buffer_size 64k;
  client_max_body_size 1m;
  server {
    listen 8080;
    location / {
      proxy_pass http://upstream_go:8000;
      proxy_http_version 1.1;
      proxy_set_header Host $http_host;
      proxy_set_header Connection "";
      proxy_set_header X-Upstream-Via nginx;
      proxy_buffering off;
      proxy_pass_request_body on;
    }
  }
}
'''


def encode_hpack_length(value, prefix_bits, first_mask):
    max_first = (1 << prefix_bits) - 1
    if value < max_first:
        return bytes([first_mask | value])
    out = bytearray([first_mask | max_first])
    value -= max_first
    while value >= 128:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def hpack_literal(name, value):
    out = bytearray(b"\x00")
    out += encode_hpack_length(len(name), 4, 0x00)
    out += name
    out += encode_hpack_length(len(value), 7, 0x00)
    out += value
    return bytes(out)


def frame(frame_type, flags, stream_id, payload):
    return struct.pack("!I", len(payload))[1:] + bytes([frame_type, flags]) + struct.pack("!I", stream_id) + payload


def recv_exact(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def h2_request_headers(host, case_id, method="GET", path="/probe", headers=()):
    items = [
        (":method", method),
        (":scheme", "https"),
        (":path", path),
        (":authority", host),
        ("x-case-id", case_id),
    ]
    items.extend(headers)
    encoded = []
    for name, value in items:
        name_bytes = name if isinstance(name, bytes) else str(name).encode("latin1")
        value_bytes = value if isinstance(value, bytes) else str(value).encode("latin1")
        encoded.append((name_bytes, value_bytes))
    return encoded


def h2_exchange(port, host, headers, body=b"", timeout=4.0):
    """Send one HTTP/2 request over TLS+ALPN and report the server's response
    or stream/connection error without decoding HPACK response headers."""
    result = {"responded": False, "rst_error": None, "goaway_error": None, "data_b64": "", "closed": False, "error": "", "alpn": ""}
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_alpn_protocols(["h2"])
    raw = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    sock = context.wrap_socket(raw, server_hostname=host)
    try:
        sock.settimeout(timeout)
        result["alpn"] = sock.selected_alpn_protocol() or ""
        block = b"".join(hpack_literal(name, value) for name, value in headers)
        flags = 0x4 | (0x1 if not body else 0x0)
        payload = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, b"") + frame(1, flags, 1, block)
        if body:
            payload += frame(0, 0x1, 1, body)
        sock.sendall(payload)
        data = bytearray()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            head = recv_exact(sock, 9)
            if head is None:
                result["closed"] = True
                break
            length = int.from_bytes(head[0:3], "big")
            frame_type, flags = head[3], head[4]
            stream_id = int.from_bytes(head[5:9], "big") & 0x7FFFFFFF
            payload = recv_exact(sock, length) if length else b""
            if payload is None:
                result["closed"] = True
                break
            if frame_type == 4 and not (flags & 1):
                sock.sendall(frame(4, 1, 0, b""))
            elif frame_type == 6 and not (flags & 1):
                sock.sendall(frame(6, 1, 0, payload))
            elif frame_type == 3:
                result["rst_error"] = int.from_bytes(payload[:4], "big") if len(payload) >= 4 else 0
                break
            elif frame_type == 7:
                result["goaway_error"] = int.from_bytes(payload[4:8], "big") if len(payload) >= 8 else 0
                break
            elif frame_type in (1, 9):
                if frame_type == 1:
                    result["responded"] = True
                if flags & 1:
                    break
            elif frame_type == 0:
                result["responded"] = True
                data += payload
                if flags & 1:
                    break
        result["data_b64"] = base64.b64encode(bytes(data)).decode()
    except (OSError, ssl.SSLError) as error:
        result["error"] = type(error).__name__
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return result


class SocketReader:
    def __init__(self, sock):
        self.sock = sock
        self.buffer = b""

    def read_until(self, marker):
        while marker not in self.buffer:
            chunk = self.sock.recv(65536)
            if not chunk:
                return None
            self.buffer += chunk
        index = self.buffer.index(marker) + len(marker)
        out, self.buffer = self.buffer[:index], self.buffer[index:]
        return out

    def read_exactly(self, count):
        while len(self.buffer) < count:
            chunk = self.sock.recv(65536)
            if not chunk:
                return None
            self.buffer += chunk
        out, self.buffer = self.buffer[:count], self.buffer[count:]
        return out

    def read_all(self):
        data = self.buffer
        self.buffer = b""
        while True:
            try:
                chunk = self.sock.recv(65536)
            except (socket.timeout, TimeoutError):
                break
            if not chunk:
                break
            data += chunk
        return data


def read_http_response(reader):
    head = reader.read_until(b"\r\n\r\n")
    if head is None:
        return None
    text = head.decode("latin1")
    lines = text.split("\r\n")
    parts = lines[0].split(" ")
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            name, value = line.split(":", 1)
            headers.setdefault(name.strip().lower(), []).append(value.strip())
    body = b""
    if "chunked" in ",".join(headers.get("transfer-encoding", [])).lower():
        while True:
            size_line = reader.read_until(b"\r\n")
            if size_line is None:
                break
            size = int(size_line.split(b";", 1)[0].strip() or b"0", 16)
            if size == 0:
                reader.read_until(b"\r\n")
                break
            chunk = reader.read_exactly(size)
            if chunk is None:
                break
            body += chunk
            reader.read_exactly(2)
    elif headers.get("content-length"):
        count = int(headers["content-length"][0])
        chunk = reader.read_exactly(count)
        if chunk is not None:
            body = chunk
    return {"status": status, "headers": headers, "body": body}


def raw_http_exchange(port, exchanges, timeout=3.0):
    """Run a sequence of send/read exchanges on one connection.

    Each exchange is {"bytes": bytes, "responses": int}: send the bytes and
    read the requested number of HTTP responses before the next exchange.
    """
    result = {"responses": [], "error": "", "closed": False}
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    sock.settimeout(timeout)
    reader = SocketReader(sock)
    try:
        for exchange in exchanges:
            sock.sendall(exchange["bytes"])
            for _ in range(exchange.get("responses", 1)):
                response = read_http_response(reader)
                if response is None:
                    result["closed"] = True
                    break
                result["responses"].append(response)
            if result["closed"]:
                break
    except (socket.timeout, TimeoutError, OSError) as error:
        result["error"] = type(error).__name__
        result["closed"] = True
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return result


def canonical_json(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError):
        return repr(value)


def canonical_request(receipt):
    fields = []
    for item in receipt.get("multipart_fields") or []:
        fields.append([
            item.get("name") or "",
            item.get("filename") or "",
            item.get("value_b64") or "",
        ])
    fields.sort()
    json_valid = bool(receipt.get("json_valid"))
    return {
        "method": receipt.get("method") or "",
        "path": receipt.get("path") or "",
        "raw_query": receipt.get("raw_query") or "",
        "query": receipt.get("query") or {},
        "query_error": bool(receipt.get("query_error")),
        "body_b64": receipt.get("body_b64") or "",
        "form": receipt.get("form") or {},
        "form_error": bool(receipt.get("form_error")),
        "json_valid": json_valid,
        "json": canonical_json(receipt.get("json_value")) if json_valid else None,
        "multipart_error": bool(receipt.get("multipart_error")),
        "multipart": fields,
    }


COMPARED_FIELDS = (
    "method", "path", "raw_query", "query", "query_error", "body_b64", "form", "form_error",
    "json_valid", "json", "multipart_error", "multipart",
)


def compare_views(views):
    """Compare canonical downstream request lists across reference upstreams."""
    differences = []
    names = [name for name in ("direct",) + SERVICES if views.get(name)]
    if len(names) < 2:
        return differences
    base_name = names[0]
    base = views[base_name]
    for other_name in names[1:]:
        other = views[other_name]
        if len(other) != len(base):
            differences.append(f"{other_name} received {len(other)} requests, {base_name} received {len(base)}")
            continue
        for index, (left, right) in enumerate(zip(base, other), start=1):
            for field in COMPARED_FIELDS:
                if left[field] != right[field]:
                    differences.append(
                        f"request {index} {field} differs: {base_name}={compact(left[field])} {other_name}={compact(right[field])}"
                    )
    return differences


def compact(value, limit=120):
    text = value if isinstance(value, str) else canonical_json(value)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def case_path_prefix(case_id):
    """Path prefix that gives one HTTP/2 case its own recorded path class."""
    return "/cases/" + case_id


def case_path(case_id, path):
    """Prefix an HTTP/2 request path with the case id."""
    if not path.startswith("/"):
        path = "/" + path
    return case_path_prefix(case_id) + path


def row_matches_case(case_id, method, row):
    """True when an access row was recorded for this HTTP/2 case.

    The request path carries the case id as a leading segment, so the
    recorded path class identifies exactly one case and one request.
    """
    if row.get("method") != method:
        return False
    segments = (row.get("path_class") or "").split("/")
    return len(segments) >= 3 and segments[1] == "cases" and segments[2] == case_id


def match_h2_rows(cases_list, h2_rows):
    """Match each HTTP/2 case to its own access row by path class and method.

    Each case sends a path prefixed with the case id, so the recorded
    path class names the case. Time plays no part in the match: access
    rows can arrive late and neighbouring cases run close together.
    """
    matched = {}
    consumed = set()
    for case in cases_list:
        if case["transport"] != "h2":
            continue
        for stage in SERVICES:
            for row in h2_rows.get(stage, []):
                row_id = row.get("id")
                if row_id in consumed:
                    continue
                if not row_matches_case(case["id"], case["method"], row):
                    continue
                consumed.add(row_id)
                matched[(case["id"], stage)] = row
                break
    return matched


def row_identity(row):
    """Return the access-row fields that identify which request a row belongs to."""
    if not row:
        return None
    keys = ("id", "at", "method", "host", "path_class", "status", "blocked", "response_source", "request_id")
    return {key: row.get(key) for key in keys}


def mismatch_lines(case_id, stages):
    """Render the matched rows, receipts and wire result for a mismatched case."""
    lines = [f"{case_id}: access rows, receipts and wire result"]
    for name, stage in stages.items():
        lines.append(f"  {name} row: {compact(stage.get('aegis_row'), limit=400)}")
        lines.append(f"  {name} row detail: {compact(stage.get('aegis_detail'), limit=400)}")
        receipts = f"count={stage.get('receipt_count')} requests={stage.get('requests') or []}"
        lines.append(f"  {name} receipts: {compact(receipts, limit=400)}")
        if stage.get("h2") is not None:
            lines.append(f"  {name} h2: {compact(stage.get('h2'), limit=400)}")
        else:
            wire = f"statuses={stage.get('wire_statuses') or []} error={stage.get('wire_error') or ''} closed={bool(stage.get('wire_closed'))}"
            lines.append(f"  {name} wire: {compact(wire, limit=400)}")
    return lines


def classify_case(case, stages, reference=None):
    """Return (outcome, details) for one case from its per-stage results.

    Each stage entry carries: aegis_rejected (bool), forwarded (bool),
    receipt_count (int), requests (list of canonical requests, absent while
    rejected), aegis_body_error (str or empty) and aegis_detail. `reference`
    is the Go reference upstream's parse of the raw request sent, which stands
    in for Aegis's Go-based inbound inspection view.
    """
    values = [stage for stage in stages.values()]
    rejected = [stage.get("aegis_rejected", False) for stage in values]
    if values and all(rejected):
        return "rejected", []
    if any(rejected):
        names = [name for name, stage in stages.items() if stage.get("aegis_rejected")]
        return "differential", ["only some reference targets were rejected by Aegis: " + ", ".join(names)]
    details = []
    for name, stage in stages.items():
        if stage.get("receipt_count", 0) == 0 and stage.get("forwarded"):
            details.append(f"{name}: upstream did not record the forwarded request")
        if stage.get("aegis_body_error"):
            details.append(f"{name}: Aegis inspection reported body error: {stage['aegis_body_error']}")
    views = {name: stage.get("requests") or [] for name, stage in stages.items() if stage.get("requests")}
    if reference:
        views = {"direct": reference, **views}
    details.extend(compare_views(views))
    if details:
        return "differential", details
    return "normalised", []
