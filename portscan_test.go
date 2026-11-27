package portscan

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestPortSetValidationAndExpansion(t *testing.T) {
	p, err := expandPorts(Combine(Ports(80, 22, 80), Range(443, 444)))
	if err != nil {
		t.Fatal(err)
	}
	want := []uint16{22, 80, 443, 444}
	if len(p) != len(want) {
		t.Fatalf("got %v", p)
	}
	for i := range want {
		if p[i] != want[i] {
			t.Fatalf("got %v", p)
		}
	}
	for _, set := range []PortSet{Ports(), Ports(0), Ports(65536), Range(1000, 1)} {
		if _, err := expandPorts(set); err == nil {
			t.Fatalf("expected invalid set: %#v", set)
		}
	}
}

func TestScanOpenAndClosed(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	open := listener.Addr().(*net.TCPAddr).Port
	closedListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := closedListener.Addr().(*net.TCPAddr).Port
	closedListener.Close()
	s, err := New(WithConcurrency(2), WithConnectTimeout(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	results, err := s.Scan(context.Background(), []string{"127.0.0.1", "127.0.0.1"}, Ports(open, closed))
	if err != nil {
		t.Fatal(err)
	}
	states := map[uint16]State{}
	count := 0
	for r := range results {
		count++
		states[r.Port] = r.State
		if r.IP == nil {
			t.Fatalf("missing IP: %+v", r)
		}
	}
	if count != 2 || states[uint16(open)] != Open || states[uint16(closed)] != Closed {
		t.Fatalf("count=%d states=%v", count, states)
	}
}

func TestScanValidation(t *testing.T) {
	s, _ := New()
	if _, err := s.Scan(context.Background(), []string{""}, Ports(80)); err == nil {
		t.Fatal("expected empty host error")
	}
	if _, err := s.Scan(context.Background(), []string{"localhost"}, Ports()); err == nil {
		t.Fatal("expected empty ports error")
	}
}
