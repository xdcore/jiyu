// doh ADDRESS CERT KEY SERVER: a resolver on DNS over HTTPS (HTTP/2, as the public ones) on ADDRESS:443 and over TLS on
// ADDRESS:853, that asks SERVER, an address and port, over UDP.
package main

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

func ask(question []byte) []byte {
	c, err := net.Dial("udp", os.Args[4])
	if err != nil {
		panic(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write(question)
	answer := make([]byte, 4096)
	n, _ := c.Read(answer)
	return answer[:n]
}

func overTLS(c net.Conn) {
	defer c.Close()
	var one sync.Mutex
	for {
		var size uint16
		if binary.Read(c, binary.BigEndian, &size) != nil {
			return
		}
		question := make([]byte, size)
		if _, err := io.ReadFull(c, question); err != nil {
			return
		}
		go func() {
			answer := ask(question)
			one.Lock()
			defer one.Unlock()
			c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...))
		}()
	}
}

func main() {
	cert, err := tls.LoadX509KeyPair(os.Args[2], os.Args[3])
	if err != nil {
		panic(err)
	}
	l, err := tls.Listen("tcp", os.Args[1]+":853", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		panic(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				panic(err)
			}
			go overTLS(c)
		}
	}()
	http.HandleFunc("/dns-query", func(w http.ResponseWriter, r *http.Request) {
		question, _ := io.ReadAll(r.Body)
		w.Header().Set("content-type", "application/dns-message")
		w.Write(ask(question))
	})
	panic(http.ListenAndServeTLS(os.Args[1]+":443", os.Args[2], os.Args[3], nil))
}
