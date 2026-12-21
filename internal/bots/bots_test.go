package bots

import (
	"net/netip"
	"strings"
	"testing"
)

func TestEveryBotHasPublishedRanges(t *testing.T) {
	for _, n := range Names() {
		if Count(n) == 0 {
			t.Errorf("%s: no ranges embedded (run packaging/bot-ranges.sh)", n)
		}
	}
	if Count("nobody") != 0 {
		t.Error("unknown bot has ranges")
	}
}

func TestVerifiedClaimedAndStranger(t *testing.T) {
	once.Do(load)
	outside := netip.MustParseAddr("192.0.2.77") // TEST-NET-1: in nobody's list
	for _, n := range Names() {
		first := prefixes[n][0].Addr()
		ua := "Mozilla/5.0 (compatible; " + strings.ToUpper(n[:1]) + n[1:] + "/2.1; +http://example.test/bot)"
		if got, claimed, verified := Classify(ua, first); got != n || !claimed || !verified {
			t.Errorf("%s from its own range: %q claimed=%v verified=%v", n, got, claimed, verified)
		}
		if got, claimed, verified := Classify(ua, outside); got != n || !claimed || verified {
			t.Errorf("%s from elsewhere: %q claimed=%v verified=%v, want claimed and not verified", n, got, claimed, verified)
		}
		if _, claimed, verified := Classify(ua, netip.Addr{}); !claimed || verified {
			t.Errorf("%s with no address must be claimed, not verified", n)
		}
	}
	if name, claimed, verified := Classify("Mozilla/5.0 Firefox/130", netip.MustParseAddr("8.8.8.8")); name != "" || claimed || verified {
		t.Errorf("a browser is not a bot: %q %v %v", name, claimed, verified)
	}
}

func TestMappedIPv6AddressIsVerified(t *testing.T) {
	once.Do(load)
	a := prefixes["bingbot"][0].Addr()
	if a.Is4() {
		mapped := netip.AddrFrom16(a.As16())
		if _, _, v := Classify("bingbot", mapped); !v {
			t.Error("a v4-mapped address must match its v4 range")
		}
	}
}
