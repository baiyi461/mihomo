package dns

import (
	"context"
	"net/netip"
	"testing"

	"github.com/metacubex/mihomo/component/fakeip"
	"github.com/metacubex/mihomo/component/resolver"
	icontext "github.com/metacubex/mihomo/context"

	D "github.com/miekg/dns"
	"go4.org/netipx"
)

func TestFakeIPDoesNotResolveToCheckEBPFBypass(t *testing.T) {
	var builder netipx.IPSetBuilder
	builder.AddPrefix(netip.MustParsePrefix("192.0.2.0/24"))
	set, err := builder.IPSet()
	if err != nil {
		t.Fatal(err)
	}
	publisher := resolver.NewEBPFBypassPublisher()
	t.Cleanup(publisher.Close)
	publisher.Publish(set, nil, nil, false)

	prefix := netip.MustParsePrefix("198.18.0.0/16")
	pool, err := fakeip.New(fakeip.Options{IPNet: prefix, Size: 16})
	if err != nil {
		t.Fatal(err)
	}
	query := new(D.Msg).SetQuestion("example.test.", D.TypeA)
	resolve := withFakeIP(&fakeip.Skipper{}, pool, nil, 1)(func(*icontext.DNSContext, *D.Msg) (*D.Msg, error) {
		t.Fatal("fake-ip query should not reach the upstream resolver")
		return nil, nil
	})
	response, err := resolve(icontext.NewDNSContext(context.Background()), query)
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Answer) != 1 {
		t.Fatalf("got %d answers, want 1", len(response.Answer))
	}
	record, ok := response.Answer[0].(*D.A)
	if !ok {
		t.Fatalf("answer type = %T, want A", response.Answer[0])
	}
	ip, ok := netip.AddrFromSlice(record.A)
	if !ok || !prefix.Contains(ip.Unmap()) {
		t.Fatalf("got %v, want an address in %s", record.A, prefix)
	}
}
