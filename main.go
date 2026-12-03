package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"time"
	"fmt"
	"net/http"
	"os"

	gosta "github.com/ReffkiAndreaPratama/Gosta"
)

func main() {
	fs := flag.NewFlagSet("microgate", flag.ContinueOnError)
	configPath := fs.String("c", "microgate.json", "config file")
	listen := fs.String("listen", "", "override listen addr")
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(1)
	}

	cfg, err := loadConfig(*configPath)
	if err != nil {
		// if no config, run empty + health
		fmt.Fprintln(os.Stderr, "warning: cannot read config:", err)
		cfg = defaultConfig()
	}
	if *listen != "" {
		cfg.Listen = *listen
	}

	gw := NewGateway(cfg)
	// hot-reload config
	go watchReload(gw, *configPath)
	handler := gosta.Chain(gosta.Recover(), gosta.LogRequests())(gw)

	fmt.Println("MicroGate listening on", cfg.Listen, "routes:", len(cfg.Routes), "tls:", cfg.TLS.Enabled)
	server := &http.Server{Addr: cfg.Listen, Handler: handler}
	if cfg.TLS.Enabled {
		tlsConf := &tls.Config{MinVersion: tls.VersionTLS12}
		if cfg.TLS.MinVersion == "1.3" { tlsConf.MinVersion = tls.VersionTLS13 }
		if cfg.TLS.ClientCAFile != "" {
			pool := x509.NewCertPool()
			if pem, e := os.ReadFile(cfg.TLS.ClientCAFile); e == nil { pool.AppendCertsFromPEM(pem) }
			tlsConf.ClientCAs = pool
			if cfg.TLS.RequireClientCert { tlsConf.ClientAuth = tls.RequireAndVerifyClientCert } else { tlsConf.ClientAuth = tls.VerifyClientCertIfGiven }
		}
		server.TLSConfig = tlsConf
		err = server.ListenAndServeTLS(cfg.TLS.CertFile, cfg.TLS.KeyFile)
	} else {
		err = server.ListenAndServe()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "server error:", err)
		os.Exit(1)
	}
}

func watchReload(gw *Gateway, configPath string) {
	interval := 2000
	for {
		time.Sleep(time.Duration(interval) * time.Millisecond)
		if c, err := loadConfig(configPath); err == nil {
			if c.ReloadIntervalMs > 0 { interval = c.ReloadIntervalMs }
			gw.UpdateConfig(c)
		}
	}
}
