package main

import (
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

	fmt.Println("MicroGate listening on", cfg.Listen, "routes:", len(cfg.Routes))
	if err := http.ListenAndServe(cfg.Listen, handler); err != nil {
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
