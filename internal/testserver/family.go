// SPDX-FileCopyrightText: The go-mail Authors
//
// SPDX-License-Identifier: MIT

package testserver

import (
	"fmt"
	"net"
	"net/netip"
)

// Family is the IP address family a TCP test server listens on.
type Family int

const (
	IPv4 Family = iota
	IPv6
)

// String satisfies the fmt.Stringer interface for the Family type.
func (f Family) String() string {
	switch f {
	case IPv4:
		return "IPv4"
	case IPv6:
		return "IPv6"
	default:
		return fmt.Sprintf("Family(%d)", int(f))
	}
}

// listenAddr returns the loopback listen address of the Family with port 0,
// so that the system picks a random free port.
func (f Family) listenAddr() (netip.AddrPort, error) {
	switch f {
	case IPv4:
		return netip.AddrPortFrom(loopbackV4, 0), nil
	case IPv6:
		return netip.AddrPortFrom(netip.IPv6Loopback(), 0), nil
	default:
		return netip.AddrPort{}, fmt.Errorf("unsupported address family: %s", f)
	}
}

// listenTCP listens on the loopback address of the Family with a random free port.
func (f Family) listenTCP() (net.Listener, error) {
	addr, err := f.listenAddr()
	if err != nil {
		return nil, err
	}
	return net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
}
