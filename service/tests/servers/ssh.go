// An SSH server that carries direct-tcpip for the user u with the password p, and changes its keys every so many bytes:
// ssh 127.0.0.1:2222 65536
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"strconv"

	"golang.org/x/crypto/ssh"
)

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func main() {
	config := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if c.User() != "u" || string(password) != "p" {
			return nil, errors.New("no")
		}
		return nil, nil
	}}
	config.RekeyThreshold = must(strconv.ParseUint(os.Args[2], 10, 64))
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	config.AddHostKey(must(ssh.NewSignerFromKey(key)))
	listener := must(net.Listen("tcp", os.Args[1]))
	for {
		go serve(must(listener.Accept()), config)
	}
}

func serve(conn net.Conn, config *ssh.ServerConfig) {
	_, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	for asked := range channels {
		var to struct {
			Host   string
			Port   uint32
			From   string
			FromAt uint32
		}
		if ssh.Unmarshal(asked.ExtraData(), &to) != nil {
			asked.Reject(ssh.Prohibited, "what?")
			continue
		}
		go func() {
			far, err := net.Dial("tcp", net.JoinHostPort(to.Host, strconv.Itoa(int(to.Port))))
			if err != nil {
				asked.Reject(ssh.ConnectionFailed, err.Error())
				return
			}
			channel, requests, err := asked.Accept()
			if err != nil {
				return
			}
			go ssh.DiscardRequests(requests)
			go func() {
				io.Copy(far, channel)
				far.(*net.TCPConn).CloseWrite()
			}()
			io.Copy(channel, far)
			channel.Close()
			far.Close()
		}()
	}
}
