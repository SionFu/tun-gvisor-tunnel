package main

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

const (
	ipv4MinimumSize = 20
	udpMinimumSize  = 8
	tcpMinimumSize  = 20
	udpProtocol     = 17
	tcpProtocol     = 6
)

type PacketInfo struct {
	Src     netip.Addr
	Dst     netip.Addr
	Proto   uint8
	SrcPort uint16
	DstPort uint16
	DNS     *DNSMessage
}

type DNSMessage struct {
	Response bool
	Names    []string
	Answers  []netip.Addr
}

func ParsePacket(pkt []byte) (PacketInfo, bool) {
	if len(pkt) < ipv4MinimumSize || pkt[0]>>4 != 4 {
		return PacketInfo{}, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < ipv4MinimumSize || len(pkt) < ihl {
		return PacketInfo{}, false
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen < ihl || totalLen > len(pkt) {
		return PacketInfo{}, false
	}
	src, srcOK := addrFromBytes(pkt[12:16])
	dst, dstOK := addrFromBytes(pkt[16:20])
	if !srcOK || !dstOK {
		return PacketInfo{}, false
	}

	info := PacketInfo{
		Src:   src,
		Dst:   dst,
		Proto: pkt[9],
	}

	payload := pkt[ihl:totalLen]
	if info.Proto == udpProtocol && len(payload) >= udpMinimumSize {
		info.SrcPort = binary.BigEndian.Uint16(payload[0:2])
		info.DstPort = binary.BigEndian.Uint16(payload[2:4])
		if info.SrcPort == 53 || info.DstPort == 53 {
			if msg, ok := ParseDNS(payload[udpMinimumSize:]); ok {
				info.DNS = &msg
			}
		}
	}

	if info.Proto == tcpProtocol && len(payload) >= tcpMinimumSize {
		info.SrcPort = binary.BigEndian.Uint16(payload[0:2])
		info.DstPort = binary.BigEndian.Uint16(payload[2:4])
	}

	return info, true
}

func addrFromBytes(b []byte) (netip.Addr, bool) {
	if len(b) != 4 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte{b[0], b[1], b[2], b[3]}), true
}

func ParseDNS(msg []byte) (DNSMessage, bool) {
	if len(msg) < 12 {
		return DNSMessage{}, false
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	out := DNSMessage{Response: msg[2]&0x80 != 0}
	off := 12

	for i := 0; i < qd; i++ {
		name, next, ok := readDNSName(msg, off, 0)
		if !ok || next+4 > len(msg) {
			return DNSMessage{}, false
		}
		out.Names = append(out.Names, name)
		off = next + 4
	}

	for i := 0; i < an; i++ {
		_, next, ok := readDNSName(msg, off, 0)
		if !ok || next+10 > len(msg) {
			return out, true
		}
		typ := binary.BigEndian.Uint16(msg[next : next+2])
		class := binary.BigEndian.Uint16(msg[next+2 : next+4])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdata := next + 10
		if rdata+rdlen > len(msg) {
			return out, true
		}
		if typ == 1 && class == 1 && rdlen == 4 {
			out.Answers = append(out.Answers, netip.AddrFrom4([4]byte{
				msg[rdata], msg[rdata+1], msg[rdata+2], msg[rdata+3],
			}))
		}
		off = rdata + rdlen
	}

	return out, true
}

func readDNSName(msg []byte, off int, depth int) (string, int, bool) {
	if depth > 8 || off >= len(msg) {
		return "", 0, false
	}
	var labels []string
	originalNext := -1
	for {
		if off >= len(msg) {
			return "", 0, false
		}
		l := int(msg[off])
		switch {
		case l == 0:
			off++
			if originalNext >= 0 {
				off = originalNext
			}
			return strings.ToLower(strings.Join(labels, ".")), off, true
		case l&0xc0 == 0xc0:
			if off+1 >= len(msg) {
				return "", 0, false
			}
			ptr := ((l & 0x3f) << 8) | int(msg[off+1])
			if originalNext < 0 {
				originalNext = off + 2
			}
			suffix, _, ok := readDNSName(msg, ptr, depth+1)
			if !ok {
				return "", 0, false
			}
			if suffix != "" {
				labels = append(labels, strings.Split(suffix, ".")...)
			}
			return strings.ToLower(strings.Join(labels, ".")), originalNext, true
		case l&0xc0 != 0:
			return "", 0, false
		default:
			off++
			if l == 0 || off+l > len(msg) {
				return "", 0, false
			}
			labels = append(labels, string(msg[off:off+l]))
			off += l
		}
	}
}
