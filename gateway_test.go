package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCheckAuth(t *testing.T) {
	// none
	if !checkAuth(httptest.NewRequest("GET", "/", nil), Auth{Type: "none"}) { t.Fatal("none") }
	// bearer
	r := httptest.NewRequest("GET", "/", nil); r.Header.Set("Authorization", "Bearer secret")
	if !checkAuth(r, Auth{Type: "bearer", Token: "secret"}) { t.Fatal("bearer ok") }
	if checkAuth(r, Auth{Type: "bearer", Token: "wrong"}) { t.Fatal("bearer wrong") }
	// apikey
	r2 := httptest.NewRequest("GET", "/", nil); r2.Header.Set("X-API-Key", "k")
	if !checkAuth(r2, Auth{Type: "apikey", Token: "k"}) { t.Fatal("apikey") }
	// basic
	r3 := httptest.NewRequest("GET", "/", nil); r3.SetBasicAuth("u", "p")
	if !checkAuth(r3, Auth{Type: "basic", User: "u", Pass: "p"}) { t.Fatal("basic") }
}

func TestMatchRoute(t *testing.T) {
	g := NewGateway(&Config{Routes: []Route{
		{Name: "api", Path: "/api", Upstream: "http://x", StripPrefix: true},
		{Name: "api-v1", Path: "/api/v1", Upstream: "http://y"},
	}})
	rt, rest := g.matchRoute("/api/v1/users")
	if rt == nil || rt.Name != "api-v1" { t.Fatalf("longest prefix: %+v", rt) }
	_ = rest
	rt, rest = g.matchRoute("/api/foo")
	if rt == nil || rt.Name != "api" { t.Fatalf("match api: %+v", rt) }
	if rest != "/foo" { t.Fatalf("strip rest=%q", rest) }
	if rt, _ := g.matchRoute("/nope"); rt != nil { t.Fatal("no match") }
}

func TestRateLimit(t *testing.T) {
	g := NewGateway(&Config{})
	key := "k"
	for i := 0; i < 3; i++ {
		if !g.allow(key, 3) { t.Fatalf("should allow %d", i) }
	}
	if g.allow(key, 3) { t.Fatal("should deny 4th") }
}

func TestHealthAndAuthAndProxy(t *testing.T) {
	// upstream
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("hello " + r.URL.Path))
	}))
	defer up.Close()

	g := NewGateway(&Config{
		Listen: "x", Health: "/health",
		Routes: []Route{{Name: "api", Path: "/api", Upstream: up.URL, StripPrefix: true, Auth: Auth{Type: "bearer", Token: "secret"}}},
	})

	// health
	rec := httptest.NewRecorder(); g.ServeHTTP(rec, httptest.NewRequest("GET", "/health", nil))
	if rec.Code != 200 { t.Fatalf("health %d", rec.Code) }

	// no auth -> 401
	rec = httptest.NewRecorder(); g.ServeHTTP(rec, httptest.NewRequest("GET", "/api/x", nil))
	if rec.Code != 401 { t.Fatalf("auth %d", rec.Code) }

	// with auth -> proxy
	req := httptest.NewRequest("GET", "/api/users", nil); req.Header.Set("Authorization", "Bearer secret")
	rec = httptest.NewRecorder(); g.ServeHTTP(rec, req)
	if rec.Code != 200 { t.Fatalf("proxy %d body=%s", rec.Code, rec.Body.String()) }
	if rec.Body.String() != "hello /users" { t.Fatalf("proxy body=%q", rec.Body.String()) }

	// metrics
	rec = httptest.NewRecorder(); g.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 200 { t.Fatal("metrics") }
}
