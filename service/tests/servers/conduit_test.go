// Volunteers' devices of Conduit's, on Psiphon's own code: CONDUIT=conduit.json BROKER=ip:port DEVICES=3 CLIENTS=2 conduit.
// Built in Psiphon's source as a test of its psiphon/common/inproxy, whose tests' helpers it uses: go test -c -o conduit.
package inproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/prng"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/protocol"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/internal/testutils"
)

// edge says what a CDN's edge says to the broker behind it
type edge struct{ http.RoundTripper }

func (e edge) RoundTrip(r *http.Request) (*http.Response, error) {
	r.Header.Set("X-Edge", "lab")
	return e.RoundTripper.RoundTrip(r)
}

// disguised is a device whose hello looks like a browser's, or like nothing, as the real ones' do
type disguised struct{ *testWebRTCDialCoordinator }

func (disguised) ProxyDTLSFingerprint(ObfuscationSecret) (string, error) {
	all := protocol.SupportedDTLSFingerprints
	return all[prng.Intn(len(all))], nil
}

func TestMain(m *testing.M) {
	if os.Getenv("CONDUIT") == "" {
		os.Exit(m.Run())
	}
	check := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	SetAllowBogonWebRTCConnections(true)
	var about struct {
		InproxyBrokerSpecs []struct {
			BrokerPublicKey, BrokerRootObfuscationSecret string
			BrokerFrontingSpecs                          []struct{ Host string }
		}
	}
	text, err := os.ReadFile(os.Getenv("CONDUIT"))
	check(err)
	check(json.Unmarshal(text, &about))
	spec := about.InproxyBrokerSpecs[0]
	key, err := SessionPublicKeyFromString(spec.BrokerPublicKey)
	check(err)
	secret, err := ObfuscationSecretFromString(spec.BrokerRootObfuscationSecret)
	check(err)
	devices, _ := strconv.Atoi(os.Getenv("DEVICES"))
	clients, _ := strconv.Atoi(os.Getenv("CLIENTS"))
	for i := range devices {
		own, err := GenerateSessionPrivateKey()
		check(err)
		way := newHTTPRoundTripper(os.Getenv("BROKER"), BrokerEndPointName)
		way.httpClient.Transport.(*http.Transport).ForceAttemptHTTP2 = false
		way.httpClient.Transport = edge{way.httpClient.Transport}
		client, err := NewBrokerClient(&testBrokerDialCoordinator{
			networkID: "lab", brokerClientPrivateKey: own, brokerPublicKey: key, brokerRootObfuscationSecret: secret,
			brokerClientRoundTripper:          way,
			brokerClientRoundTripperSucceeded: func(RoundTripper) {},
			brokerClientRoundTripperFailed:    func(_ RoundTripper, err error) { fmt.Println("the broker:", err) },
			brokerClientNoMatch:               func(RoundTripper) {},
		})
		check(err)
		limits, err := common.NewProxyLimits(&common.ProxyLimitsConfig{MaxCommonClients: clients})
		check(err)
		name := fmt.Sprintf("device-%d", i)
		proxy, err := NewProxy(&ProxyConfig{
			Logger:                     testutils.NewTestLoggerWithComponent(name),
			WaitForNetworkConnectivity: func() bool { return true },
			GetCurrentNetworkContext:   context.Background,
			GetBrokerClient:            func(context.Context) (*BrokerClient, func(), error) { return client, func() {}, nil },
			GetBaseAPIParameters: func(bool) (common.APIParameters, string, error) {
				return common.APIParameters{"sponsor_id": "FFFFFFFFFFFFFFFF", "propagation_channel_id": "FFFFFFFFFFFFFFFF", "client_version": "1", "client_platform": "Android_4.4.4_lab",
					"client_build_rev": "0000000000000000", "device_region": "DE", "session_id": "00000000000000000000000000000000"}, "lab", nil
			},
			MakeWebRTCDialCoordinator: func() (WebRTCDialCoordinator, error) {
				return disguised{&testWebRTCDialCoordinator{networkID: "lab", disableSTUN: true, disablePortMapping: true, disableIPv6ICECandidates: true,
					setNATType: func(NATType) {}, setPortMappingTypes: func(PortMappingTypes) {}, bindToDevice: func(int) error { return nil },
					webRTCAwaitReadyToProxyTimeout: 10 * time.Second, proxyRelayInactivityTimeout: 5 * time.Minute}}, nil
			},
			HandleTacticsPayload: func(string, bool, []byte) bool { return false },
			ActivityUpdater: func(announcing, connecting, connected int32, up, down int64, _ time.Duration, _, _ map[string]RegionActivitySnapshot) {
				fmt.Printf("%s: %d wait, %d connect, %d connected, %d up, %d down\n", name, announcing, connecting, connected, up, down)
			},
			MustUpgrade: func() { panic("the broker wants a newer device") },
			ProxyLimits: limits,
		})
		check(err)
		go proxy.Run(context.Background())
	}
	select {}
}
