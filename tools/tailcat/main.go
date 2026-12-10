// tenimon-tailcat transports one authenticated Tenimon service. Secrets cross
// anonymous parent-owned pipes, never arguments, environment or log output.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"time"

	"github.com/skip2/go-qrcode"
	"github.com/tailscale/tailcat"
)

type request struct {
	Identity  *tailcat.PrivateKey `json:"identity,omitempty"`
	Address   string              `json:"address,omitempty"`
	Port      uint16              `json:"port,omitempty"`
	LocalPort uint16              `json:"local_port,omitempty"`
	URL       string              `json:"url,omitempty"`
}

type output struct {
	Kind     string              `json:"kind"`
	Identity *tailcat.PrivateKey `json:"identity,omitempty"`
	Address  string              `json:"address,omitempty"`
	Port     uint16              `json:"port,omitempty"`
	URL      string              `json:"url,omitempty"`
	Rows     []string            `json:"rows,omitempty"`
}

func main() {
	clientMode := flag.Bool("client", false, "Forward an authenticated server through a local port")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 4096), 65536)
	if !scanner.Scan() {
		return
	}
	var init request
	if json.Unmarshal(scanner.Bytes(), &init) != nil {
		return
	}
	var mu sync.Mutex
	write := func(v output) error { mu.Lock(); defer mu.Unlock(); return json.NewEncoder(os.Stdout).Encode(v) }
	var connections sync.Map
	track := func(c net.Conn) { connections.Store(c, true) }
	release := func(c net.Conn) { c.Close(); connections.Delete(c) }
	go func() { <-ctx.Done(); connections.Range(func(k, _ any) bool { k.(net.Conn).Close(); return true }) }()
	if *clientMode {
		go func() {
			for scanner.Scan() {
			}
			stop()
		}()
		err := runClient(ctx, init, write, track, release)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Encrypted sharing transport unavailable")
		}
		return
	}
	if init.LocalPort == 0 || init.Port == 0 {
		return
	}
	identity := init.Identity
	if identity == nil {
		identity = tailcat.NewPrivateKey()
	}
	server := &tailcat.Server{Key: identity.Private, PresharedKey: identity.Public.PresharedKey, Logf: func(string, ...any) {}}
	if len(identity.Public.Region) > 0 {
		server.Region = identity.Public.Region[0]
	} else {
		server.RegionID = identity.Public.RegionID
	}
	server.OnTCP = func(port uint16) func(net.Conn) {
		if port != init.Port {
			return nil
		}
		return func(in net.Conn) {
			track(in)
			defer release(in)
			out, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(init.LocalPort))))
			if err != nil {
				return
			}
			track(out)
			defer release(out)
			proxyScreen(in, out)
		}
	}
	// Read EOF immediately, including while relay discovery is still in progress.
	commands := make(chan request, 8)
	go func() {
		defer stop()
		for scanner.Scan() {
			var r request
			if json.Unmarshal(scanner.Bytes(), &r) != nil {
				return
			}
			select {
			case commands <- r:
			case <-ctx.Done():
				return
			}
		}
	}()
	startup, cancel := context.WithTimeout(ctx, 25*time.Second)
	err := server.StartContext(startup)
	cancel()
	if err != nil {
		return
	}
	defer server.Close()
	address := server.TailcatAddr()
	info, err := tailcat.ParseAddr(address)
	if err != nil {
		return
	}
	identity.Public = info // Save the selected region, PSK and discovery identity.
	if write(output{Kind: "ready", Identity: identity, Address: string(address)}) != nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case r := <-commands:
			if r.URL == "" {
				continue
			}
			qr, err := qrcode.New(r.URL, qrcode.Medium)
			if err != nil {
				return
			}
			rows := []string{}
			for _, row := range qr.Bitmap() {
				line := make([]byte, len(row))
				for i, dark := range row {
					line[i] = '0'
					if dark {
						line[i] = '1'
					}
				}
				rows = append(rows, string(line))
			}
			if write(output{Kind: "qr", URL: r.URL, Rows: rows}) != nil {
				return
			}
		}
	}
}

func runClient(ctx context.Context, init request, write func(output) error, track, release func(net.Conn)) error {
	if init.Address == "" || init.Port == 0 {
		return fmt.Errorf("invalid endpoint")
	}
	client := tailcat.NewClient(tailcat.Addr(init.Address))
	client.Logf = func(string, ...any) {}
	defer client.Close()
	startup, cancel := context.WithTimeout(ctx, 15*time.Second)
	_, err := client.Ping(startup)
	cancel()
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	go func() { <-ctx.Done(); listener.Close() }()
	if err := write(output{Kind: "client", Port: uint16(listener.Addr().(*net.TCPAddr).Port)}); err != nil {
		return err
	}
	for {
		incoming, err := listener.Accept()
		if err != nil {
			return err
		}
		track(incoming)
		go func(in net.Conn) {
			defer release(in)
			dial, cancel := context.WithTimeout(ctx, 10*time.Second)
			out, err := client.DialTCPPort(dial, init.Port)
			cancel()
			if err != nil {
				return
			}
			track(out)
			defer release(out)
			proxyScreen(in, out)
		}(incoming)
	}
}

// Closing either direction closes both; screen streams have no half-close mode.
func proxyScreen(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(a, b); done <- struct{}{} }()
	go func() { io.Copy(b, a); done <- struct{}{} }()
	<-done
	a.Close()
	b.Close()
	<-done
}
