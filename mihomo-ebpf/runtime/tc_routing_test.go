//go:build with_ebpf && (linux || android)

package runtime

import (
	"net/netip"
	"testing"

	ECommon "github.com/metacubex/mihomo-ebpf"
	"github.com/sagernet/netlink"

	"golang.org/x/sys/unix"
)

func TestTCPolicyRoutes(t *testing.T) {
	for _, testCase := range []struct {
		name     string
		family   int
		prefixes []netip.Prefix
	}{
		{
			"IPv4",
			unix.AF_INET,
			[]netip.Prefix{
				netip.MustParsePrefix("0.0.0.0/1"),
				netip.MustParsePrefix("128.0.0.0/1"),
			},
		},
		{
			"IPv6",
			unix.AF_INET6,
			[]netip.Prefix{
				netip.MustParsePrefix("::/1"),
				netip.MustParsePrefix("8000::/1"),
			},
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			routes := tcPolicyRoutesForTable(7, testCase.family, tcPolicyRoutingTable)
			if len(routes) != len(testCase.prefixes) {
				t.Fatalf("unexpected route count: %d", len(routes))
			}
			wantScope := uint8(unix.RT_SCOPE_HOST)
			if testCase.family == unix.AF_INET6 {
				wantScope = unix.RT_SCOPE_UNIVERSE
			}
			for index, route := range routes {
				if route.LinkIndex != 7 || route.Family != testCase.family ||
					route.Table != tcPolicyRoutingTable || route.Type != unix.RTN_LOCAL ||
					uint8(route.Scope) != wantScope || route.Protocol != unix.RTPROT_STATIC {
					t.Fatalf("unexpected route: %+v", route)
				}
				if destination := routeDestination(route.Dst); destination != testCase.prefixes[index] {
					t.Fatalf("unexpected destination: %s", destination)
				}
			}
		})
	}
}

func TestTCPolicyRule(t *testing.T) {
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		rule := tcPolicyRuleFor(family, ECommon.DefaultTCRoutingMark, tcPolicyRoutingTable, tcPolicyRoutingPriority)
		if rule.Family != family || rule.Priority != tcPolicyRoutingPriority ||
			rule.Table != tcPolicyRoutingTable || rule.Mark != ECommon.DefaultTCRoutingMark ||
			!rule.MarkSet || rule.Mask != int(ECommon.DefaultTCRoutingMark) {
			t.Fatalf("unexpected policy rule: %+v", rule)
		}
	}
}

func TestTCPolicyRuleMarkBits(t *testing.T) {
	for _, testCase := range []struct {
		name    string
		mark    uint32
		mask    int
		setMask bool
		want    uint32
	}{
		{name: "unmarked", want: 0},
		{name: "masked", mark: 0x80010000, mask: 0x1FFFF, setMask: true, want: 0x1FFFF},
		{name: "mark without mask", mark: 1, want: ^uint32(0)},
		{name: "zero mark with mask", mask: 0xFFFF, setMask: true, want: 0xFFFF},
	} {
		rule := netlink.NewRule()
		rule.Mark = testCase.mark
		if testCase.setMask {
			rule.Mask = testCase.mask
		}
		if bits := tcPolicyRuleMarkBits(*rule); bits != testCase.want {
			t.Fatalf("%s: policy rule bits = %#x, want %#x", testCase.name, bits, testCase.want)
		}
	}
}

func TestSelectTCPolicyMark(t *testing.T) {
	if mark := selectTCPolicyMark(0); mark != 1<<30 {
		t.Fatalf("unexpected preferred policy mark: %#x", mark)
	}
	usedHighBits := ^uint32(0) &^ (1 << 7)
	if mark := selectTCPolicyMark(usedHighBits); mark != 1<<7 {
		t.Fatalf("unexpected low-bit fallback policy mark: %#x", mark)
	}
	if mark := selectTCPolicyMark(^uint32(0)); mark != 0 {
		t.Fatalf("expected no policy mark, got %#x", mark)
	}
}

func TestMatchesTCPolicyRoute(t *testing.T) {
	routes := tcPolicyRoutesForTable(7, unix.AF_INET, tcPolicyRoutingTable)
	if !matchesTCPolicyRoute(routes[0], routes) {
		t.Fatal("expected route did not match")
	}
	conflict := routes[0]
	conflict.LinkIndex++
	if matchesTCPolicyRoute(conflict, routes) {
		t.Fatal("route on another interface matched")
	}
	conflict = routes[0]
	conflict.Dst = tcPolicyRoutesForTable(7, unix.AF_INET6, tcPolicyRoutingTable)[0].Dst
	if matchesTCPolicyRoute(conflict, routes) {
		t.Fatal("route with another destination matched")
	}
}
