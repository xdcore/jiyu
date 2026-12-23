// psiphond without its panic wrapper: `generate <dir> <ip> PROTOCOL:port ...` writes its configs and the server entry
// into dir, `run <dir>` runs them.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/server"
)

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func main() {
	dir := os.Args[2]
	file := func(name string) string { return filepath.Join(dir, name) }
	if os.Args[1] == "run" {
		config, err := os.ReadFile(file("psiphond.config"))
		check(err)
		check(server.RunServices(config))
		return
	}
	params := &server.GenerateConfigParams{
		ServerIPAddress:            os.Args[3],
		TunnelProtocolPorts:        map[string]int{},
		LogFilename:                file("psiphond.log"),
		LogLevel:                   os.Getenv("LOG_LEVEL"),
		TrafficRulesConfigFilename: file("traffic.json"),
		OSLConfigFilename:          file("osl.json"),
		TacticsConfigFilename:      file("tactics.json"),
		Region:                     "DE",
		Passthrough:                os.Getenv("PASSTHROUGH") != "",
		EnableGQUIC:                os.Getenv("GQUIC") != "",
	}
	for _, one := range os.Args[4:] {
		name, port, _ := strings.Cut(one, ":")
		number, err := strconv.Atoi(port)
		check(err)
		params.TunnelProtocolPorts[name] = number
	}
	config, traffic, osl, tactics, entry, err := server.GenerateConfig(params)
	check(err)
	for name, content := range map[string][]byte{"psiphond.config": config, "traffic.json": traffic, "osl.json": osl, "tactics.json": tactics, "entry": entry} {
		check(os.WriteFile(file(name), content, 0o600))
	}
}
