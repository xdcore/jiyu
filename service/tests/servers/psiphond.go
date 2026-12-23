// psiphond without its panic wrapper: `generate <dir> <ip> PROTOCOL:port ...` writes its configs and the server entry
// into dir, `run <dir>` runs them. With an INPROXY protocol it is Conduit's broker too, and `conduit.json` says how that is reached.
// Built in Psiphon's own source, with -tags PSIPHON_ENABLE_REFRACTION_NETWORKING for CONJURE-OSSH.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/inproxy"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/protocol"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/server"
)

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func must[T any](value T, err error) T {
	check(err)
	return value
}

func main() {
	dir := os.Args[2]
	file := func(name string) string { return filepath.Join(dir, name) }
	if os.Args[1] == "run" {
		check(server.RunServices(must(os.ReadFile(file("psiphond.config")))))
		return
	}
	public, private, err := protocol.NewServerEntrySignatureKeyPair()
	check(err)
	params := &server.GenerateConfigParams{
		ServerIPAddress:               os.Args[3],
		TunnelProtocolPorts:           map[string]int{},
		LogFilename:                   file("psiphond.log"),
		LogLevel:                      os.Getenv("LOG_LEVEL"),
		TrafficRulesConfigFilename:    file("traffic.json"),
		OSLConfigFilename:             file("osl.json"),
		TacticsConfigFilename:         file("tactics.json"),
		Region:                        "DE",
		Passthrough:                   os.Getenv("PASSTHROUGH") != "",
		EnableGQUIC:                   os.Getenv("GQUIC") != "",
		ServerEntrySignaturePublicKey: public, ServerEntrySignaturePrivateKey: private,
	}
	conduit := false
	for _, one := range os.Args[4:] {
		name, port, _ := strings.Cut(one, ":")
		params.TunnelProtocolPorts[name] = must(strconv.Atoi(port))
		conduit = conduit || strings.HasPrefix(name, "INPROXY")
	}
	config, traffic, osl, tactics, entry, err := server.GenerateConfig(params)
	check(err)
	if conduit {
		key, secret, shared := must(inproxy.GenerateSessionPrivateKey()), must(inproxy.GenerateRootObfuscationSecret()), must(inproxy.MakeID())
		spec := map[string]any{"BrokerPublicKey": must(key.GetPublicKey()).String(), "BrokerRootObfuscationSecret": secret.String(),
			"BrokerFrontingSpecs": []any{map[string]any{"FrontingProviderID": "AKAMAI", "Addresses": []string{`a[0-9]{3}\.g\.akamai\.net`}, "DisableSNI": true, "SkipVerify": true, "Host": os.Args[3]}}}
		about := map[string]any{"InproxyBrokerSpecs": []any{spec}, "InproxyCommonCompartmentIDs": []string{shared.String()}, "InproxyTunnelProtocolSelectionProbability": 1.0}
		check(os.WriteFile(file("conduit.json"), must(json.Marshal(about)), 0o600))
		about["InproxyAllowProxy"], about["InproxyAllowClient"], about["InproxyAllBrokerSpecs"] = true, true, about["InproxyBrokerSpecs"]
		about["InproxyAllCommonCompartmentIDs"], about["InproxyEnableProxyQuality"] = about["InproxyCommonCompartmentIDs"], false
		with := func(text []byte, change func(map[string]any)) []byte {
			var all map[string]any
			check(json.Unmarshal(text, &all))
			change(all)
			return must(json.Marshal(all))
		}
		tactics = with(tactics, func(t map[string]any) {
			t["DefaultTactics"] = map[string]any{"TTL": "1m", "Parameters": about}
		})
		config = with(config, func(c map[string]any) {
			c["MeekRequiredHeaders"] = map[string]string{"X-Edge": "lab"}
			c["MeekServerRunInproxyBroker"], c["InproxyBrokerSessionPrivateKey"], c["InproxyBrokerObfuscationRootSecret"] = true, key.String(), secret.String()
			c["InproxyBrokerServerEntrySignaturePublicKey"], c["InproxyBrokerAllowCommonASNMatching"], c["InproxyBrokerAllowBogonWebRTCConnections"] = public, true, true
		})
	}
	for name, content := range map[string][]byte{"psiphond.config": config, "traffic.json": traffic, "osl.json": osl, "tactics.json": tactics, "entry": entry} {
		check(os.WriteFile(file(name), content, 0o600))
	}
}
