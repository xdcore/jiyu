// A volunteer's device as Tor's Snowflake has one (pion): the offer on stdin, its answer on stdout as one line of JSON,
// and every message of the channel back as it came. -deaf N: it stops answering after N messages.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/pion/webrtc/v4"
)

func main() {
	deaf := flag.Int("deaf", 0, "")
	stun := flag.String("stun", "", "")
	flag.Parse()
	offer, err := io.ReadAll(os.Stdin)
	check(err)
	settings := webrtc.SettingEngine{}
	settings.SetIncludeLoopbackCandidate(true)
	config := webrtc.Configuration{}
	if *stun != "" {
		config.ICEServers = []webrtc.ICEServer{{URLs: []string{*stun}}}
	}
	pc, err := webrtc.NewAPI(webrtc.WithSettingEngine(settings)).NewPeerConnection(config)
	check(err)
	gone := make(chan struct{})
	pc.OnConnectionStateChange(func(s webrtc.PeerConnectionState) {
		fmt.Fprintln(os.Stderr, "state", s)
		if s == webrtc.PeerConnectionStateFailed || s == webrtc.PeerConnectionStateClosed || s == webrtc.PeerConnectionStateDisconnected {
			close(gone)
		}
	})
	pc.OnDataChannel(func(dc *webrtc.DataChannel) {
		fmt.Fprintln(os.Stderr, "channel", dc.Label(), dc.Ordered(), *dc.ID())
		count := 0
		dc.OnMessage(func(m webrtc.DataChannelMessage) {
			count++
			if *deaf > 0 && count > *deaf {
				return
			}
			for dc.BufferedAmount() > 1<<20 {
				time.Sleep(time.Millisecond)
			}
			if err := dc.Send(m.Data); err != nil {
				fmt.Fprintln(os.Stderr, "send", err)
			}
		})
		dc.OnClose(func() { fmt.Fprintln(os.Stderr, "channel closed") })
	})
	check(pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: string(offer)}))
	answer, err := pc.CreateAnswer(nil)
	check(err)
	done := webrtc.GatheringCompletePromise(pc)
	check(pc.SetLocalDescription(answer))
	<-done
	check(json.NewEncoder(os.Stdout).Encode(pc.LocalDescription().SDP))
	select {
	case <-gone:
	case <-time.After(90 * time.Second):
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
