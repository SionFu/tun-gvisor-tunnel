package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func main() {
	var cfg Config
	var domains string

	flag.StringVar(&cfg.Mode, "mode", "client", "client or server")
	flag.StringVar(&cfg.TUNName, "tun", "tun0", "TUN device name")
	flag.StringVar(&cfg.ListenAddr, "listen", ":3389", "server listen address")
	flag.StringVar(&cfg.ServerAddr, "server", "127.0.0.1:3389", "client server address")
	flag.StringVar(&domains, "allow", "", "comma-separated domain whitelist, e.g. example.com,api.example.org")
	flag.DurationVar(&cfg.ReconnectDelay, "reconnect-delay", 2*time.Second, "client reconnect delay")
	flag.Parse()

	cfg.AllowDomains = splitDomains(domains)
	if cfg.Mode == "client" && len(cfg.AllowDomains) == 0 {
		log.Fatal("client mode requires at least one -allow domain")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	tun, err := OpenTUN(cfg.TUNName)
	if err != nil {
		log.Fatalf("open TUN: %v", err)
	}
	defer tun.Close()

	switch cfg.Mode {
	case "client":
		err = runClient(ctx, cfg, tun)
	case "server":
		err = runServer(ctx, cfg, tun)
	default:
		err = fmt.Errorf("unknown mode %q", cfg.Mode)
	}
	if err != nil && ctx.Err() == nil {
		log.Fatal(err)
	}
}

func splitDomains(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(strings.TrimSuffix(strings.ToLower(part), "."))
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

type Config struct {
	Mode           string
	TUNName        string
	ListenAddr     string
	ServerAddr     string
	AllowDomains   []string
	ReconnectDelay time.Duration
}

func runClient(ctx context.Context, cfg Config, tun *os.File) error {
	filter := NewDomainFilter(cfg.AllowDomains)
	log.Printf("client using domain whitelist: %s", strings.Join(cfg.AllowDomains, ", "))

	for ctx.Err() == nil {
		conn, err := net.Dial("tcp", cfg.ServerAddr)
		if err != nil {
			log.Printf("connect %s: %v", cfg.ServerAddr, err)
			sleepContext(ctx, cfg.ReconnectDelay)
			continue
		}
		log.Printf("connected to %s", cfg.ServerAddr)

		if err := ClientHandshake(conn); err != nil {
			conn.Close()
			log.Printf("handshake: %v", err)
			sleepContext(ctx, cfg.ReconnectDelay)
			continue
		}

		err = pumpClient(ctx, tun, conn, filter)
		conn.Close()
		if ctx.Err() == nil {
			log.Printf("connection ended: %v", err)
			sleepContext(ctx, cfg.ReconnectDelay)
		}
	}
	return ctx.Err()
}

func runServer(ctx context.Context, cfg Config, tun *os.File) error {
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return err
	}
	defer ln.Close()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	log.Printf("server listening on %s", cfg.ListenAddr)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			log.Printf("accept: %v", err)
			continue
		}
		go func() {
			defer conn.Close()
			if err := ServerHandshake(conn); err != nil {
				log.Printf("handshake from %s: %v", conn.RemoteAddr(), err)
				return
			}
			log.Printf("accepted tunnel from %s", conn.RemoteAddr())
			if err := pumpServer(ctx, tun, conn); err != nil && ctx.Err() == nil {
				log.Printf("tunnel %s ended: %v", conn.RemoteAddr(), err)
			}
		}()
	}
}

func sleepContext(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
