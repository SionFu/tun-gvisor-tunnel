package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
)

const (
	handshakeClient = "TUN1 CLIENT\n"
	handshakeServer = "TUN1 OK\n"
	maxFrameSize    = 65535
)

// This is an explicit custom tunnel handshake. It intentionally does not mimic
// RDP or any other real protocol.
func ClientHandshake(conn net.Conn) error {
	if _, err := io.WriteString(conn, handshakeClient); err != nil {
		return err
	}
	buf := make([]byte, len(handshakeServer))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return err
	}
	if string(buf) != handshakeServer {
		return fmt.Errorf("unexpected server handshake %q", string(buf))
	}
	return nil
}

func ServerHandshake(conn net.Conn) error {
	buf := make([]byte, len(handshakeClient))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return err
	}
	if string(buf) != handshakeClient {
		return fmt.Errorf("unexpected client handshake %q", string(buf))
	}
	_, err := io.WriteString(conn, handshakeServer)
	return err
}

func WriteFrame(w io.Writer, pkt []byte) error {
	if len(pkt) > maxFrameSize {
		return fmt.Errorf("packet too large: %d", len(pkt))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(pkt)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(pkt)
	return err
}

func ReadFrame(r io.Reader, buf []byte) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > maxFrameSize {
		return nil, fmt.Errorf("invalid frame size %d", n)
	}
	if int(n) > cap(buf) {
		buf = make([]byte, n)
	} else {
		buf = buf[:n]
	}
	_, err := io.ReadFull(r, buf)
	return buf, err
}

func ClonePacket(pkt []byte) []byte {
	return bytes.Clone(pkt)
}
