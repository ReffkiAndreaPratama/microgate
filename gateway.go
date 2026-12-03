package main

import (
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Gateway.
type Gateway struct {
	cfg     *Config
	mu      sync.Mutex
	windows map[string]*window // rate-limit per key+route
}

type window struct {
	count   int
	resetAt time.Time
}

func NewGateway(cfg *Config) *Gateway {
	return &Gateway{cfg: cfg, windows: map[string]*window{}}
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// health
	if r.URL.Path == g.cfg.Health {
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
	for i := range g.cfg.Routes {
		rt := &g.cfg.Routes[i]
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
	}
	return false
}

func (g *Gateway) allow(key string, perMin int) bool {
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
	target, err := url.Parse(route.Upstream)
	if err != nil {
		http.Error(w, "bad upstream", http.StatusBadGateway)
		return
	}

	retries := route.Retry
	if retries < 0 {
		retries = 0
	}

	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			req.URL.Path = singleJoin(target.Path, rest)
			req.Host = target.Host
			// preserve query
			if r.URL.RawQuery != "" {
				req.URL.RawQuery = r.URL.RawQuery
			}
			req.Header.Set("X-Forwarded-Host", r.Host)
			req.Header.Set("X-Forwarded-For", clientIP(r))
			req.Header.Set("X-Forwarded-Proto", scheme(r))
		},
	}

	attempts := retries + 1
	for i := 0; i < attempts; i++ {
		rec := &retryRecorder{ResponseWriter: w, header: http.Header{}}
		// clone body for retry
		proxy.ServeHTTP(rec, r)
		if rec.status < 500 || i == attempts-1 {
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
