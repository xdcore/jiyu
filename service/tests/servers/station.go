// A registrar of Conjure's over HTTPS and its station, on the official library's keys, ports and transport:
// station REGISTRAR:443 PHANTOM, the phantom being an address of this host the registrations are given.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/refraction-networking/conjure/pkg/core"
	"github.com/refraction-networking/conjure/pkg/transports"
	"github.com/refraction-networking/conjure/pkg/transports/wrapping/min"
	pb "github.com/refraction-networking/conjure/proto"
	"google.golang.org/protobuf/proto"
)

type registration struct {
	transports.Registration
	secret []byte
	covert string
	proxy  bool
}

func (r registration) SharedSecret() []byte { return r.secret }

// one registration's, by the tag its connection begins with
type registrations map[string]transports.Registration

func (r registrations) GetRegistrations(net.IP) map[string]transports.Registration { return r }

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func pipe(a, b net.Conn) {
	go func() { io.Copy(a, b); a.Close(); b.Close() }()
	io.Copy(b, a)
	a.Close()
	b.Close()
}

// the station: the first bytes say whose the connection is, and it goes where the registration said
func carry(conn net.Conn, phantom net.IP, known registrations) {
	var came bytes.Buffer
	one := make([]byte, 4096)
	for {
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		n, err := conn.Read(one)
		if err != nil {
			log.Println("nothing that is known came:", err, came.Len())
			conn.Close()
			return
		}
		came.Write(one[:n])
		found, wrapped, err := min.Transport{}.WrapConnection(&came, conn, phantom, known)
		if err == transports.ErrTryAgain {
			continue
		} else if err != nil {
			log.Println("not of a registration:", err)
			conn.Close()
			return
		}
		conn.SetReadDeadline(time.Time{})
		reg := found.(registration)
		// from an address that is not the client's, as a server checks
		covert, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: phantom}}).Dial("tcp", reg.covert)
		if err != nil {
			log.Println(err)
			conn.Close()
			return
		}
		if reg.proxy {
			from, to := conn.RemoteAddr().(*net.TCPAddr), conn.LocalAddr().(*net.TCPAddr)
			fmt.Fprintf(covert, "PROXY TCP4 %s %s %d %d\r\n", from.IP, to.IP, from.Port, to.Port)
		}
		pipe(wrapped, covert)
		return
	}
}

func main() {
	phantom := net.ParseIP(os.Args[2]).To4()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(1000 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	http.HandleFunc("/api/register-bidirectional", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		said := &pb.C2SWrapper{}
		if err := proto.Unmarshal(body, said); err != nil || r.Method != "POST" || len(said.GetSharedSecret()) != 32 {
			log.Println("no registration:", err)
			http.Error(w, "", 400)
			return
		}
		of := said.GetRegistrationPayload()
		version := uint(of.GetClientLibVersion())
		keys, err := core.GenSharedKeys(version, said.GetSharedSecret(), of.GetTransport())
		check(err)
		params, err := min.Transport{}.ParseParams(version, of.GetTransportParams())
		if err != nil || of.GetTransport() != pb.TransportType_Min || !of.GetV4Support() || of.GetDecoyListGeneration() == 0 {
			log.Println("a registration that no station takes:", err, of)
			http.Error(w, "", 400)
			return
		}
		port, err := min.Transport{}.GetDstPort(version, keys.ConjureSeed, params)
		check(err)
		at, err := net.Listen("tcp", fmt.Sprintf("%s:%d", phantom, port))
		if err != nil {
			http.Error(w, "", 500)
			return
		}
		reg := registration{secret: keys.SharedSecret, covert: of.GetCovertAddress(), proxy: of.GetFlags().GetProxyHeader()}
		go func() {
			defer at.Close()
			at.(*net.TCPListener).SetDeadline(time.Now().Add(30 * time.Second))
			if conn, err := at.Accept(); err == nil {
				go carry(conn, phantom, registrations{min.Transport{}.GetIdentifier(reg): reg})
			}
		}()
		ip, to := binary.BigEndian.Uint32(phantom), uint32(port)
		answer, _ := proto.Marshal(&pb.RegistrationResponse{Ipv4Addr: &ip, DstPort: &to})
		log.Println("registered", of.GetCovertAddress(), "at", at.Addr())
		w.Write(answer)
	})
	server := &http.Server{Addr: os.Args[1], TLSConfig: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}}
	check(server.ListenAndServeTLS("", ""))
}
