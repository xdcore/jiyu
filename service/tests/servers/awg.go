// The AmneziaWG server of net/src/against.rs: amneziawg-go on a TUN of its own, its UAPI settings on stdin.
// awg <tun> <address/bits>
package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func main() {
	config, err := io.ReadAll(os.Stdin)
	must(err)
	link, err := tun.CreateTUN(os.Args[1], 1420)
	must(err)
	server := device.NewDevice(link, conn.NewDefaultBind(), device.NewLogger(device.LogLevelVerbose, ""))
	must(server.IpcSet(string(config)))
	must(server.Up())
	for _, command := range []string{"ip addr add " + os.Args[2] + " dev " + os.Args[1], "ip link set " + os.Args[1] + " up"} {
		args := strings.Fields(command)
		must(exec.Command(args[0], args[1:]...).Run())
	}
	fmt.Println("ready")
	<-server.Wait()
}
