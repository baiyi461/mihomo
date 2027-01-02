//go:build with_ebpf && linux && ebpf_integration

package runtime

import (
	"os"
	"runtime"
	"testing"

	"github.com/metacubex/mihomo-ebpf/internal/ownership"
	"github.com/sagernet/netlink"
	"github.com/vishvananda/netns"
)

func TestSharedSysctlLeasesRestoreAfterLastInstanceIntegration(t *testing.T) {
	runtime.LockOSThread()
	original, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	defer original.Close()
	isolated, err := netns.New()
	if err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a test network namespace: %v", err)
	}
	defer isolated.Close()
	defer func() {
		if err := netns.Set(original); err != nil {
			t.Errorf("restore network namespace: %v", err)
			return // let Go discard the thread rather than reuse it
		}
		runtime.UnlockOSThread()
	}()
	const name = "sblease0"
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}, PeerName: "sblease1"}); err != nil {
		t.Fatal(err)
	}
	localnet := sharedRewriteLocalnetPath(name)
	arp := tcInterfaceSysctlPath(name, "arp_announce")
	if err := os.WriteFile(localnet, []byte("0"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(arp, []byte("0"), 0644); err != nil {
		t.Fatal(err)
	}
	var first, second, firstARP, secondARP *ownership.InstanceLease
	defer releaseSharedRewriteLocalnet(name, &first)
	defer releaseSharedRewriteLocalnet(name, &second)
	defer releaseSharedArpAnnounce(name, &firstARP)
	defer releaseSharedArpAnnounce(name, &secondARP)
	for _, lease := range []**ownership.InstanceLease{&first, &second} {
		if err := claimSharedRewriteLocalnet(name, lease); err != nil {
			t.Fatal(err)
		}
	}
	for _, lease := range []**ownership.InstanceLease{&firstARP, &secondARP} {
		if err := claimSharedArpAnnounce(name, lease); err != nil {
			t.Fatal(err)
		}
	}
	if err := releaseSharedRewriteLocalnet(name, &first); err != nil {
		t.Fatal(err)
	}
	if err := releaseSharedArpAnnounce(name, &firstARP); err != nil {
		t.Fatal(err)
	}
	if value, _ := readTCSysctl(localnet); value != "1" {
		t.Fatal("first instance restored a setting still leased")
	}
	if value, _ := readTCSysctl(arp); value != "2" {
		t.Fatal("first instance restored arp_announce still leased")
	}
	if err := releaseSharedRewriteLocalnet(name, &second); err != nil {
		t.Fatal(err)
	}
	if err := releaseSharedArpAnnounce(name, &secondARP); err != nil {
		t.Fatal(err)
	}
	if value, _ := readTCSysctl(localnet); value != "0" {
		t.Fatalf("last instance did not restore route_localnet: %s", value)
	}
	if value, _ := readTCSysctl(arp); value != "0" {
		t.Fatalf("last instance did not restore arp_announce: %s", value)
	}
}
