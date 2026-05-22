package main

import (
	"log"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type DomainFilter struct {
	allow []string
	mu    sync.RWMutex
	ips   map[netip.Addr]time.Time
}

func NewDomainFilter(allow []string) *DomainFilter {
	return &DomainFilter{
		allow: allow,
		ips:   make(map[netip.Addr]time.Time),
	}
}

func (f *DomainFilter) Observe(info PacketInfo) {
	if info.DNS == nil {
		return
	}

	matched := false
	for _, name := range info.DNS.Names {
		if f.DomainAllowed(name) {
			matched = true
			break
		}
	}
	if !matched {
		return
	}

	if len(info.DNS.Answers) == 0 {
		return
	}

	expires := time.Now().Add(10 * time.Minute)
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, addr := range info.DNS.Answers {
		f.ips[addr] = expires
		log.Printf("whitelist learned %s for DNS names %v", addr, info.DNS.Names)
	}
}

func (f *DomainFilter) ShouldTunnel(info PacketInfo) bool {
	if info.DNS != nil {
		for _, name := range info.DNS.Names {
			if f.DomainAllowed(name) {
				return true
			}
		}
		return false
	}

	now := time.Now()
	f.mu.RLock()
	exp, ok := f.ips[info.Dst]
	f.mu.RUnlock()
	if ok && now.Before(exp) {
		return true
	}
	if ok {
		f.mu.Lock()
		delete(f.ips, info.Dst)
		f.mu.Unlock()
	}
	return false
}

func (f *DomainFilter) DomainAllowed(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for _, allowed := range f.allow {
		if name == allowed || strings.HasSuffix(name, "."+allowed) {
			return true
		}
	}
	return false
}
