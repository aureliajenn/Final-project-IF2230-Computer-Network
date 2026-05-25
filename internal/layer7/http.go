package layer7

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"magi-system/internal/core"
)

const DefaultHTTPPort uint16 = 80

type HTTPRequest struct {
	Method  string
	Path    string
	Version string
	Headers map[string]string
}

type HTTPResponse struct {
	Version    string
	StatusCode int
	Reason     string
	Headers    map[string]string
	Body       []byte
}

type HTTPURL struct {
	Host       string
	ResolvedIP string
	Port       uint16
	Path       string
}

type HTTPServer struct {
	Host     *core.Host
	Root     string
	Port     uint16
	listener *MagiSocket
	running  bool
}

var localHTTPHostnames = map[string]string{
	"www.magi.com": "192.168.1.20",
}

func RegisterLocalHTTPHostname(hostname, ip string) error {
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	ip = strings.TrimSpace(ip)
	if hostname == "" {
		return fmt.Errorf("hostname must not be empty")
	}
	if net.ParseIP(ip).To4() == nil {
		return fmt.Errorf("local hostname mapping for %s must point to an IPv4 address", hostname)
	}
	localHTTPHostnames[hostname] = ip
	return nil
}

func ParseHTTPRequest(data []byte) (*HTTPRequest, error) {
	header, _, _ := bytes.Cut(data, []byte("\r\n\r\n"))
	lines := strings.Split(string(header), "\r\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return nil, fmt.Errorf("empty HTTP request")
	}

	parts := strings.Fields(lines[0])
	if len(parts) != 3 {
		return nil, fmt.Errorf("malformed request line")
	}
	if parts[0] != "GET" {
		return nil, fmt.Errorf("unsupported HTTP method %s", parts[0])
	}
	if parts[2] != "HTTP/1.1" && parts[2] != "HTTP/1.0" {
		return nil, fmt.Errorf("unsupported HTTP version %s", parts[2])
	}
	if !strings.HasPrefix(parts[1], "/") {
		return nil, fmt.Errorf("request path must start with /")
	}

	req := &HTTPRequest{
		Method:  parts[0],
		Path:    parts[1],
		Version: parts[2],
		Headers: make(map[string]string),
	}
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("malformed header %q", line)
		}
		req.Headers[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
	}
	return req, nil
}

func ParseHTTPResponse(data []byte) (*HTTPResponse, error) {
	header, body, ok := bytes.Cut(data, []byte("\r\n\r\n"))
	if !ok {
		return nil, fmt.Errorf("HTTP response missing header terminator")
	}

	lines := strings.Split(string(header), "\r\n")
	if len(lines) == 0 {
		return nil, fmt.Errorf("empty HTTP response")
	}
	parts := strings.SplitN(lines[0], " ", 3)
	if len(parts) < 3 {
		return nil, fmt.Errorf("malformed status line")
	}
	code, err := strconv.Atoi(parts[1])
	if err != nil {
		return nil, fmt.Errorf("invalid status code %q", parts[1])
	}

	resp := &HTTPResponse{
		Version:    parts[0],
		StatusCode: code,
		Reason:     parts[2],
		Headers:    make(map[string]string),
		Body:       append([]byte(nil), body...),
	}
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("malformed header %q", line)
		}
		resp.Headers[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
	}
	return resp, nil
}

func BuildHTTPResponse(code int, reason, contentType string, body []byte) []byte {
	var b strings.Builder
	b.WriteString("HTTP/1.1 ")
	b.WriteString(strconv.Itoa(code))
	b.WriteByte(' ')
	b.WriteString(reason)
	b.WriteString("\r\n")
	b.WriteString("Content-Length: ")
	b.WriteString(strconv.Itoa(len(body)))
	b.WriteString("\r\n")
	b.WriteString("Content-Type: ")
	b.WriteString(contentType)
	b.WriteString("\r\n")
	b.WriteString("Connection: close\r\n")
	b.WriteString("\r\n")
	out := []byte(b.String())
	out = append(out, body...)
	return out
}

func ParseHTTPURL(raw string) (*HTTPURL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("empty URL")
	}
	if strings.Contains(raw, "://") && !strings.HasPrefix(strings.ToLower(raw), "http://") {
		return nil, fmt.Errorf("only http:// URLs are supported")
	}
	raw = strings.TrimPrefix(raw, "http://")

	hostPort := raw
	path := "/"
	if slash := strings.IndexByte(raw, '/'); slash >= 0 {
		hostPort = raw[:slash]
		path = raw[slash:]
	}
	if hostPort == "" {
		return nil, fmt.Errorf("missing HTTP host")
	}

	host := hostPort
	port := DefaultHTTPPort
	if h, p, ok := strings.Cut(hostPort, ":"); ok {
		host = h
		parsed, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("invalid HTTP port %q", p)
		}
		port = uint16(parsed)
	}
	resolvedIP := host
	if net.ParseIP(host).To4() == nil {
		mappedIP, ok := localHTTPHostnames[strings.ToLower(host)]
		if !ok {
			return nil, fmt.Errorf("DNS not integrated yet; unknown hostname. Use IP or add a local mapping.")
		}
		resolvedIP = mappedIP
	}
	if path == "" {
		path = "/"
	}

	return &HTTPURL{Host: host, ResolvedIP: resolvedIP, Port: port, Path: path}, nil
}

func StartHTTPServer(host *core.Host, root string) (*HTTPServer, error) {
	if host == nil {
		return nil, fmt.Errorf("HTTP server host must not be nil")
	}
	if root == "" {
		root = "."
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("HTTP root %q: %w", root, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("HTTP root %q is not a directory", root)
	}

	sock, err := NewMagiSocket(host, AF_INET, SOCK_STREAM)
	if err != nil {
		return nil, err
	}
	if err := sock.Bind("0.0.0.0", DefaultHTTPPort); err != nil {
		return nil, err
	}
	if err := sock.Listen(4); err != nil {
		_ = sock.Close()
		return nil, err
	}

	absRoot, err := filepath.Abs(root)
	if err != nil {
		absRoot = root
	}
	server := &HTTPServer{
		Host:     host,
		Root:     filepath.Clean(absRoot),
		Port:     DefaultHTTPPort,
		listener: sock,
		running:  true,
	}
	fmt.Printf("[HTTP] %s serving %s on port %d\n", host.Name, server.Root, server.Port)
	return server, nil
}

func (s *HTTPServer) HandlePending() {
	if s == nil || !s.running || s.listener == nil {
		return
	}

	for {
		conn, remote, err := s.listener.Accept()
		if err != nil {
			fmt.Printf("[HTTP] %s accept failed: %v\n", s.Host.Name, err)
			return
		}
		if conn == nil {
			return
		}

		data, err := conn.Recv(65535)
		if err != nil {
			fmt.Printf("[HTTP] %s recv failed from %s: %v\n", s.Host.Name, remote.String(), err)
			continue
		}
		if len(data) == 0 {
			fmt.Printf("[HTTP] %s accepted %s but no request data is ready\n", s.Host.Name, remote.String())
			continue
		}

		req, err := ParseHTTPRequest(data)
		var resp []byte
		if err != nil {
			body := []byte("400 Bad Request\n")
			resp = BuildHTTPResponse(400, "Bad Request", "text/plain", body)
			fmt.Printf("[HTTP] %s <- %s bad request: %v\n", s.Host.Name, remote.String(), err)
		} else {
			resp = s.responseFor(req)
			fmt.Printf("[HTTP] %s <- %s GET %s\n", s.Host.Name, remote.String(), req.Path)
		}

		if err := conn.Send(resp); err != nil {
			fmt.Printf("[HTTP] %s send failed to %s: %v\n", s.Host.Name, remote.String(), err)
		}
	}
}

func (s *HTTPServer) Stop() error {
	if s == nil || !s.running {
		return nil
	}
	s.running = false
	if s.listener != nil {
		return s.listener.Close()
	}
	return nil
}

func HTTPGet(host *core.Host, rawURL string, pump func()) (*HTTPResponse, error) {
	target, err := ParseHTTPURL(rawURL)
	if err != nil {
		return nil, err
	}
	if pump != nil {
		pump()
	}

	sock, err := NewMagiSocket(host, AF_INET, SOCK_STREAM)
	if err != nil {
		return nil, err
	}
	if err := sock.Connect(target.ResolvedIP, target.Port); err != nil {
		return nil, err
	}

	request := buildHTTPGetRequest(target)
	if err := sock.Send(request); err != nil {
		_ = sock.Close()
		return nil, err
	}
	if pump != nil {
		pump()
	}

	var data []byte
	for i := 0; i < 3; i++ {
		chunk, err := sock.Recv(65535)
		if err != nil {
			_ = sock.Close()
			return nil, err
		}
		if len(chunk) > 0 {
			data = append(data, chunk...)
			break
		}
		if pump != nil {
			pump()
		}
	}
	if len(data) == 0 {
		_ = sock.Close()
		return nil, fmt.Errorf("HTTP response was empty")
	}

	resp, err := ParseHTTPResponse(data)
	if closeErr := sock.Close(); closeErr != nil {
		fmt.Printf("[HTTP] client close warning: %v\n", closeErr)
	}
	if err != nil {
		return nil, err
	}
	fmt.Printf("[HTTP] GET %s:%d%s via %s -> %d %s (%d bytes)\n",
		target.Host, target.Port, target.Path, target.ResolvedIP, resp.StatusCode, resp.Reason, len(resp.Body))
	return resp, nil
}

func buildHTTPGetRequest(target *HTTPURL) []byte {
	hostHeader := target.Host
	if target.Port != DefaultHTTPPort {
		hostHeader = fmt.Sprintf("%s:%d", target.Host, target.Port)
	}

	var b strings.Builder
	b.WriteString("GET ")
	b.WriteString(target.Path)
	b.WriteString(" HTTP/1.1\r\n")
	b.WriteString("Host: ")
	b.WriteString(hostHeader)
	b.WriteString("\r\n")
	b.WriteString("Connection: close\r\n")
	b.WriteString("\r\n")
	return []byte(b.String())
}

func (s *HTTPServer) responseFor(req *HTTPRequest) []byte {
	filePath, status, reason := s.resolvePath(req.Path)
	if status != 200 {
		body := []byte(fmt.Sprintf("%d %s\n", status, reason))
		return BuildHTTPResponse(status, reason, "text/plain", body)
	}

	body, err := os.ReadFile(filePath)
	if err != nil {
		errBody := []byte("404 Not Found\n")
		return BuildHTTPResponse(404, "Not Found", "text/plain", errBody)
	}
	return BuildHTTPResponse(200, "OK", contentTypeFor(filePath), body)
}

func (s *HTTPServer) resolvePath(requestPath string) (string, int, string) {
	pathOnly := requestPath
	if q := strings.IndexAny(pathOnly, "?#"); q >= 0 {
		pathOnly = pathOnly[:q]
	}
	if pathOnly == "" || pathOnly == "/" {
		pathOnly = "/index.html"
	}
	if strings.Contains(pathOnly, "\x00") {
		return "", 403, "Forbidden"
	}

	cleanRel := filepath.Clean(strings.TrimPrefix(pathOnly, "/"))
	if cleanRel == "." || cleanRel == string(filepath.Separator) {
		cleanRel = "index.html"
	}
	if cleanRel == ".." || strings.HasPrefix(cleanRel, "../") || filepath.IsAbs(cleanRel) {
		return "", 403, "Forbidden"
	}

	fullPath := filepath.Join(s.Root, cleanRel)
	rel, err := filepath.Rel(s.Root, fullPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", 403, "Forbidden"
	}

	info, err := os.Stat(fullPath)
	if err != nil {
		return "", 404, "Not Found"
	}
	if info.IsDir() {
		index := filepath.Join(fullPath, "index.html")
		if indexInfo, err := os.Stat(index); err == nil && !indexInfo.IsDir() {
			return index, 200, "OK"
		}
		return "", 403, "Forbidden"
	}
	return fullPath, 200, "OK"
}

func contentTypeFor(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".html", ".htm":
		return "text/html"
	case ".css":
		return "text/css"
	case ".js":
		return "application/javascript"
	case ".txt":
		return "text/plain"
	case ".json":
		return "application/json"
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".gif":
		return "image/gif"
	case ".svg":
		return "image/svg+xml"
	default:
		return "application/octet-stream"
	}
}
