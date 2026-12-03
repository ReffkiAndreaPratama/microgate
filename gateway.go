package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"sync/atomic"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Gateway.
type Gateway struct {
	cfg     atomic.Pointer[Config]
	mu      sync.Mutex
	windows map[string]*window // rate-limit per key+route
	rr      uint64
	reqs    atomic.Uint64
	errs    atomic.Uint64
	limited atomic.Uint64
	healthy sync.Map // routeName|upstream -> bool
	rl      RateLimitStore
}

type window struct {
	count   int
	resetAt time.Time
}

func NewGateway(cfg *Config) *Gateway {
	g := &Gateway{windows: map[string]*window{}}
	g.cfg.Store(cfg)
	// rate limit store
	if cfg.RateLimitStore == "file" {
		dir := cfg.RateLimitDir
		if dir == "" { dir = os.TempDir() + "/microgate-rl" }
		g.rl = newFileRateLimit(dir)
	} else {
		g.rl = newMemoryRateLimit()
	}
	go g.startHealthChecks()
	return g
}

// UpdateConfig hot-reloads configuration.
func (g *Gateway) UpdateConfig(cfg *Config) { g.cfg.Store(cfg) }

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.reqs.Add(1)
	// metrics
	if r.URL.Path == "/metrics" {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(g.metrics()))
		return
	}
	// health
	if r.URL.Path == g.cfg.Load().Health {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"status":"ok","service":"microgate"}`))
		return
	}

	route, rest := g.matchRoute(r.URL.Path)
	if route == nil {
		http.NotFound(w, r)
		return
	}

	// auth
	if !checkAuth(r, route.Auth) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="microgate"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	// rate limit
	if route.RateLimitPerMin > 0 {
		key := route.Name + "|" + clientIP(r)
		if !g.allow(key, route.RateLimitPerMin) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
	}

	// proxy with retry
	g.proxy(w, r, route, rest)
}

func (g *Gateway) matchRoute(path string) (*Route, string) {
	var best *Route
	var bestRest string
	for i := range g.cfg.Load().Routes {
		rt := &g.cfg.Load().Routes[i]
		prefix := strings.TrimSuffix(rt.Path, "/")
		if prefix == "" {
			prefix = "/"
		}
		if path == prefix || strings.HasPrefix(path, prefix+"/") || prefix == "/" {
			rest := path
			if rt.StripPrefix {
				rest = strings.TrimPrefix(path, prefix)
				if rest == "" {
					rest = "/"
				}
				if !strings.HasPrefix(rest, "/") {
					rest = "/" + rest
				}
			}
			if best == nil || len(prefix) > len(strings.TrimSuffix(best.Path, "/")) {
				best = rt
				bestRest = rest
			}
		}
	}
	return best, bestRest
}

func checkAuth(r *http.Request, a Auth) bool {
	switch strings.ToLower(a.Type) {
	case "", "none":
		return true
	case "bearer":
		h := r.Header.Get("Authorization")
		return h == "Bearer "+a.Token || h == "bearer "+a.Token
	case "apikey":
		key := a.Key
		if key == "" {
			key = "X-API-Key"
		}
		return r.Header.Get(key) == a.Token
	case "basic":
		u, p, ok := r.BasicAuth()
		return ok && u == a.User && p == a.Pass
	case "jwt":
		h := r.Header.Get("Authorization")
		tok := strings.TrimPrefix(strings.TrimPrefix(h, "Bearer "), "bearer ")
		if tok == "" { tok = r.URL.Query().Get("token") }
		return verifyJWT(tok, a.Secret)
	}
	return false
}

func (g *Gateway) allow(key string, perMin int) bool {
	if g.rl != nil {
		return g.rl.Allow(key, perMin)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	win := g.windows[key]
	if win == nil || now.After(win.resetAt) {
		win = &window{count: 0, resetAt: now.Add(time.Minute)}
		g.windows[key] = win
	}
	win.count++
	return win.count <= perMin
}

func (g *Gateway) proxy(w http.ResponseWriter, r *http.Request, route *Route, rest string) {
	upstreamStr := g.getUpstream(route)
	target, err := url.Parse(upstreamStr)
	if err != nil {
		g.errs.Add(1)
		http.Error(w, "bad upstream", http.StatusBadGateway)
		return
	}

	retries := route.Retry
	if retries < 0 {
		retries = 0
	}

	// read body once so it can be replayed across retries
	bodyBytes, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()

	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			path := rest
			if route.RewritePath != "" {
				path = route.RewritePath
			}
			req.URL.Path = singleJoin(target.Path, path)
			req.Host = target.Host
			if r.URL.RawQuery != "" {
				req.URL.RawQuery = r.URL.RawQuery
			}
			req.Header.Set("X-Forwarded-Host", r.Host)
			req.Header.Set("X-Forwarded-For", clientIP(r))
			req.Header.Set("X-Forwarded-Proto", scheme(r))
			for _, h := range route.RemoveHeaders {
				req.Header.Del(h)
			}
			for k, v := range route.AddHeaders {
				req.Header.Set(k, v)
			}
		},
	}

	attempts := retries + 1
	for i := 0; i < attempts; i++ {
		rec := &retryRecorder{ResponseWriter: w, header: http.Header{}}
		req := r.Clone(r.Context())
		req.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		req.ContentLength = int64(len(bodyBytes))
		if route.TimeoutMs > 0 {
			ctx, cancel := context.WithTimeout(req.Context(), time.Duration(route.TimeoutMs)*time.Millisecond)
			req = req.WithContext(ctx)
			proxy.ServeHTTP(rec, req)
			cancel()
		} else {
			proxy.ServeHTTP(rec, req)
		}
		if rec.status < 500 || i == attempts-1 {
			if rec.status >= 500 {
				g.errs.Add(1)
			}
			rec.flush(w)
			return
		}
	}
}

type retryRecorder struct {
	http.ResponseWriter
	header http.Header
	status int
	body   []byte
	wrote  bool
}

func (r *retryRecorder) Header() http.Header {
	if r.header == nil {
		r.header = http.Header{}
	}
	return r.header
}
func (r *retryRecorder) WriteHeader(code int) { r.status = code; r.wrote = true }
func (r *retryRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = 200
	}
	r.body = append(r.body, b...)
	r.wrote = true
	return len(b), nil
}

func (r *retryRecorder) flush(w http.ResponseWriter) {
	for k, vs := range r.header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	status := r.status
	if status == 0 {
		status = 200
	}
	w.WriteHeader(status)
	_, _ = w.Write(r.body)
}

func singleJoin(a, b string) string {
	a = strings.TrimSuffix(a, "/")
	if !strings.HasPrefix(b, "/") {
		b = "/" + b
	}
	return a + b
}

func clientIP(r *http.Request) string {
	if v := r.Header.Get("X-Forwarded-For"); v != "" {
		return strings.TrimSpace(strings.Split(v, ",")[0])
	}
	host := r.RemoteAddr
	if i := strings.LastIndex(host, ":"); i >= 0 {
		return host[:i]
	}
	return host
}

func scheme(r *http.Request) string {
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		return "https"
	}
	return "http"
}

func (g *Gateway) metrics() string {
	return "microgate_requests_total " + itoaU(g.reqs.Load()) + "\n" +
		"microgate_errors_total " + itoaU(g.errs.Load()) + "\n" +
		"microgate_rate_limited_total " + itoaU(g.limited.Load()) + "\n"
}

func itoaU(n uint64) string {
	if n == 0 { return "0" }
	var b [20]byte
	i := len(b)
	for n > 0 { i--; b[i] = byte('0' + n%10); n /= 10 }
	return string(b[i:])
}

func verifyJWT(token, secret string) bool {
	if token == "" || secret == "" { return false }
	parts := strings.Split(token, ".")
	if len(parts) != 3 { return false }
	// verify HS256 signature
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(parts[0] + "." + parts[1]))
	expected := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(parts[2])) { return false }
	// not expired
	if payload, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
		var claims map[string]any
		if json.Unmarshal(payload, &claims) == nil {
			if exp, ok := claims["exp"].(float64); ok {
				if int64(exp) < time.Now().Unix() { return false }
			}
		}
	}
	return true
}

func (g *Gateway) getUpstream(route *Route) string {
	// gather candidates
	var candidates []string
	if route.Upstream != "" { candidates = append(candidates, route.Upstream) }
	candidates = append(candidates, route.Upstreams...)
	// filter healthy
	var healthyList []string
	for _, u := range candidates {
		if g.isHealthy(route.Name, u) { healthyList = append(healthyList, u) }
	}
	if len(healthyList) == 0 { healthyList = candidates }
	if len(healthyList) == 0 { return route.Upstream }
	n := atomic.AddUint64(&g.rr, 1)
	return healthyList[int(n-1)%len(healthyList)]
}

func (g *Gateway) isHealthy(name, upstream string) bool {
	if v, ok := g.healthy.Load(name + "|" + upstream); ok { return v.(bool) }
	return true
}

func (g *Gateway) startHealthChecks() {
	client := &http.Client{Timeout: 2 * time.Second}
	for {
		time.Sleep(2 * time.Second)
		cfg := g.cfg.Load()
		if cfg == nil {
			continue
		}
		interval := 5000
		for _, route := range cfg.Routes {
			path := route.HealthCheckPath
			if path == "" {
				continue
			}
			if route.HealthCheckIntervalMs > 0 {
				interval = route.HealthCheckIntervalMs
			}
			upstreams := append([]string{}, route.Upstreams...)
			if route.Upstream != "" {
				upstreams = append([]string{route.Upstream}, upstreams...)
			}
			for _, u := range upstreams {
				url := strings.TrimSuffix(u, "/") + path
				resp, err := client.Get(url)
				ok := err == nil && resp != nil && resp.StatusCode < 500
				if resp != nil {
					resp.Body.Close()
				}
				g.healthy.Store(route.Name+"|"+u, ok)
			}
		}
		_ = interval
		time.Sleep(3 * time.Second)
	}
}
