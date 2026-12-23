// A CDN's edges: any site's Host on any address, over HTTP/1.1, 2 and 3; and the filter before them, which never answers a
// ClientHello of a name it does not let through.
// cdn ORIGIN FRONT NAMES EDGE...   env H2=0 for HTTP/1.1 alone, CUT=seconds a TCP connection lives, LAST=requests it takes, CERT and KEY its files; NAMES are let through, those with a ! refuse another's Host (403)
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"math/big"
	mrand "math/rand"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// cutter resets every connection after a while
type cutter struct {
	net.Listener
	after float64
}

var cuts atomic.Int64

func (c cutter) Accept() (net.Conn, error) {
	conn, err := c.Listener.Accept()
	if err == nil && c.after > 0 {
		time.AfterFunc(time.Duration((0.5+mrand.Float64())*c.after*float64(time.Second)), func() {
			conn.(*net.TCPConn).SetLinger(0)
			conn.Close()
			cuts.Add(1)
		})
	}
	return conn, err
}

func main() {
	origin, front, names, edges := os.Args[1], os.Args[2], map[string]bool{}, os.Args[4:]
	for _, n := range strings.Split(os.Args[3], ",") {
		names[strings.TrimPrefix(n, "!")] = strings.HasPrefix(n, "!")
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(1000 * time.Hour), DNSNames: []string{"a248.e.akamai.net"}}
	der, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	if f := os.Getenv("CERT"); f != "" {
		var err error
		if cert, err = tls.LoadX509KeyPair(f, os.Getenv("KEY")); err != nil {
			log.Fatal(err)
		}
	}
	to, _ := url.Parse(origin)
	proxy := httputil.NewSingleHostReverseProxy(to)
	proxy.FlushInterval = -1
	proxy.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, MaxIdleConnsPerHost: 64, ForceAttemptHTTP2: false, TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}
	director := proxy.Director
	proxy.Director = func(r *http.Request) { host := r.Host; director(r); r.Host = host; r.Header.Set("X-Edge", "lab") }
	var asked, hellos, dropped atomic.Int64
	last, _ := strconv.Atoi(os.Getenv("LAST"))
	cut, _ := strconv.ParseFloat(os.Getenv("CUT"), 64)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		if r.Host != front || (r.TLS != nil && names[r.TLS.ServerName]) {
			http.Error(w, "Forbidden", 403)
			return
		}
		if last > 0 && r.ProtoMajor < 3 && asked.Load()%int64(last) == 0 {
			w.Header().Set("Connection", "close")
		}
		proxy.ServeHTTP(w, r)
	})
	config := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}}
	if os.Getenv("H2") == "0" {
		config.NextProtos = []string{"http/1.1"}
	}
	config.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		hellos.Add(1)
		if _, ok := names[h.ServerName]; !ok {
			dropped.Add(1)
			time.Sleep(time.Minute)
			return nil, fmt.Errorf("filtered")
		}
		return nil, nil
	}
	quicTLS := http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}})
	quicTLS.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if _, ok := names[h.ServerName]; !ok {
			return nil, fmt.Errorf("filtered")
		}
		return nil, nil
	}
	for _, at := range edges {
		l, err := net.Listen("tcp", at+":443")
		if err != nil {
			log.Fatal(err)
		}
		server := &http.Server{Handler: handler, TLSConfig: config, ErrorLog: log.New(os.NewFile(0, "none"), "", 0)}
		if os.Getenv("H2") == "0" {
			server.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
		}
		go server.ServeTLS(cutter{l, cut}, "", "")
		plain, _ := net.Listen("tcp", at+":80")
		go http.Serve(plain, handler)
		udp, err := net.ListenPacket("udp", at+":443")
		if err != nil {
			log.Fatal(err)
		}
		h3 := &http3.Server{Handler: handler, TLSConfig: quicTLS, QUICConfig: &quic.Config{}}
		go h3.Serve(udp)
	}
	for {
		time.Sleep(time.Second)
		if f := os.Getenv("COUNTS"); f != "" {
			os.WriteFile(f, []byte(fmt.Sprintf("hellos %d dropped %d requests %d cuts %d\n", hellos.Load(), dropped.Load(), asked.Load(), cuts.Load())), 0o600)
		}
	}
}
