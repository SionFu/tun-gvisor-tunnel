package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"sync"
)

func pumpClient(ctx context.Context, tun *os.File, conn net.Conn, filter *DomainFilter) error {
	errc := make(chan error, 2)
	var writeMu sync.Mutex

	go func() {
		buf := make([]byte, maxFrameSize)
		for {
			n, err := tun.Read(buf)
			if err != nil {
				errc <- err
				return
			}
			pkt := ClonePacket(buf[:n])
			info, ok := ParsePacket(pkt)
			if !ok {
				continue
			}
			filter.Observe(info)
			if !filter.ShouldTunnel(info) {
				continue
			}
			writeMu.Lock()
			err = WriteFrame(conn, pkt)
			writeMu.Unlock()
			if err != nil {
				errc <- err
				return
			}
		}
	}()

	go func() {
		buf := make([]byte, maxFrameSize)
		for {
			pkt, err := ReadFrame(conn, buf)
			if err != nil {
				errc <- err
				return
			}
			if info, ok := ParsePacket(pkt); ok {
				filter.Observe(info)
			}
			if _, err := tun.Write(pkt); err != nil {
				errc <- err
				return
			}
		}
	}()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-errc:
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
}

func pumpServer(ctx context.Context, tun *os.File, conn net.Conn) error {
	errc := make(chan error, 2)
	var writeMu sync.Mutex

	go func() {
		buf := make([]byte, maxFrameSize)
		for {
			pkt, err := ReadFrame(conn, buf)
			if err != nil {
				errc <- err
				return
			}
			if _, err := tun.Write(pkt); err != nil {
				errc <- err
				return
			}
		}
	}()

	go func() {
		buf := make([]byte, maxFrameSize)
		for {
			n, err := tun.Read(buf)
			if err != nil {
				errc <- err
				return
			}
			writeMu.Lock()
			err = WriteFrame(conn, buf[:n])
			writeMu.Unlock()
			if err != nil {
				errc <- err
				return
			}
		}
	}()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-errc:
		if errors.Is(err, io.EOF) {
			log.Printf("peer closed tunnel")
			return nil
		}
		return err
	}
}
