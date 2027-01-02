//go:build with_ebpf && (linux || android)

// Regression cases adapted from CHIZI-0618/sing-box at 4af7ae48.
package runtime

import (
	"errors"
	"maps"
	"slices"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
	commonEBPF "github.com/metacubex/mihomo-ebpf"
	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
)

func TestTCXUnsupportedError(t *testing.T) {
	if !tcxUnsupportedError(CiliumEBPF.ErrNotSupported) ||
		!tcxUnsupportedError(errors.Join(errors.New("attach"), unix.EOPNOTSUPP)) ||
		!tcxUnsupportedError(unix.ENOSYS) {
		t.Fatal("expected unsupported TCX errors to be classified")
	}
	if tcxUnsupportedError(unix.EPERM) || tcxUnsupportedError(unix.EINVAL) {
		t.Fatal("permission and interface-specific errors must not disable TCX globally")
	}
}

func TestTCVethNamesFitLinuxLimit(t *testing.T) {
	redirectName, deliveryName, err := nextTCDeliveryNames()
	if err != nil {
		t.Fatal(err)
	}
	if len(redirectName) > 15 || len(deliveryName) > 15 {
		t.Fatalf("delivery link names exceed Linux limit: %q %q", redirectName, deliveryName)
	}
	if redirectName == deliveryName {
		t.Fatal("delivery link names are identical")
	}
}

// The interface lock is named after the interface index, not the interface, so
// retaining an attachment whose index the kernel has already handed to a
// different interface makes both claim one lock.
func TestRetainLocalAttachmentStates(t *testing.T) {
	attachment := func(name string, index int, framing commonEBPF.TCLinkFraming, role tcInterfaceRole) *tcInterfaceAttachment {
		return &tcInterfaceAttachment{interfaceName: name, interfaceIndex: index, framing: framing, role: role}
	}
	state := func(index int, framing commonEBPF.TCLinkFraming, role tcInterfaceRole) tcAttachmentState {
		return tcAttachmentState{index: index, framing: framing, role: role}
	}
	shared := state(2, commonEBPF.TCLinkFramingEthernet, tcInterfaceRole{shared: true})
	local := state(19, commonEBPF.TCLinkFramingRawIP, tcInterfaceRole{local: true})
	newDefault := state(20, commonEBPF.TCLinkFramingRawIP, tcInterfaceRole{local: true})
	claimed := state(5, commonEBPF.TCLinkFramingRawIP, tcInterfaceRole{shared: true})
	for _, testCase := range []struct {
		name           string
		localInterface string
		desired        map[string]tcAttachmentState
		attachments    []*tcInterfaceAttachment
		want           map[string]tcAttachmentState
	}{
		{
			name:        "during handoff",
			desired:     map[string]tcAttachmentState{"wlan2": shared},
			attachments: []*tcInterfaceAttachment{attachment("rmnet_data1", 19, commonEBPF.TCLinkFramingRawIP, tcInterfaceRole{local: true})},
			want:        map[string]tcAttachmentState{"wlan2": shared, "rmnet_data1": local},
		},
		{
			name:           "does not override new default",
			localInterface: "rmnet_data2",
			desired:        map[string]tcAttachmentState{"rmnet_data2": newDefault},
			attachments:    []*tcInterfaceAttachment{attachment("rmnet_data1", 19, commonEBPF.TCLinkFramingRawIP, tcInterfaceRole{local: true})},
			want:           map[string]tcAttachmentState{"rmnet_data2": newDefault},
		},
		{
			name:        "drops reused index",
			desired:     map[string]tcAttachmentState{"rmnet_data0": claimed},
			attachments: []*tcInterfaceAttachment{attachment("wlan0", 5, commonEBPF.TCLinkFramingEthernet, tcInterfaceRole{local: true})},
			want:        map[string]tcAttachmentState{"rmnet_data0": claimed},
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			retainLocalAttachmentStates(testCase.localInterface, testCase.desired, testCase.attachments)
			if !maps.Equal(testCase.desired, testCase.want) {
				t.Fatalf("retained state = %+v, want %+v", testCase.desired, testCase.want)
			}
		})
	}
}

func TestTransitionTCXInterfaceRole(t *testing.T) {
	for _, testCase := range []struct {
		name       string
		current    tcInterfaceRole
		desired    tcInterfaceRole
		hasLocal   bool
		failShared bool
		wantErr    bool
		want       []string
	}{
		{
			name:     "attaches before detach",
			current:  tcInterfaceRole{local: true},
			desired:  tcInterfaceRole{shared: true},
			hasLocal: true,
			want:     []string{"attach-shared", "detach-local"},
		},
		{
			name:       "rolls back new links",
			desired:    tcInterfaceRole{local: true, shared: true},
			failShared: true,
			wantErr:    true,
			want:       []string{"attach-local", "attach-shared", "detach-local"},
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			var events []string
			err := transitionTCXInterfaceRole(
				testCase.current,
				testCase.desired,
				testCase.hasLocal,
				false,
				func(local bool) error {
					if local {
						events = append(events, "attach-local")
						return nil
					}
					events = append(events, "attach-shared")
					if testCase.failShared {
						return errors.New("shared attach failed")
					}
					return nil
				},
				func(local bool) error {
					if local {
						events = append(events, "detach-local")
					} else {
						events = append(events, "detach-shared")
					}
					return nil
				},
			)
			if (err != nil) != testCase.wantErr {
				t.Fatalf("transition error = %v, wantErr %v", err, testCase.wantErr)
			}
			if !slices.Equal(events, testCase.want) {
				t.Fatalf("unexpected TCX transition order: got %v, want %v", events, testCase.want)
			}
		})
	}
}

// A reconcile that cannot detach has to retry on the next pass rather than
// forget the attachment.
func TestDataPlaneRetriesRetiredAttachments(t *testing.T) {
	const count = 17 // One failed reconcile can retire more than 16 attachments.
	fail, released := true, 0
	detachErr := errors.New("device busy")
	plane := &tcDataPlane{}
	for range count {
		attachment := &tcInterfaceAttachment{
			localFilter: &netlink.BpfFilter{},
			lockOwned:   true,
			lock:        closerFunc(func() error { released++; return nil }),
			detachFilter: func(*netlink.BpfFilter) error {
				if fail {
					return detachErr
				}
				return nil
			},
		}
		if err := attachment.Close(); !errors.Is(err, detachErr) {
			t.Fatalf("initial detach: %v", err)
		}
		plane.retainRetiredAttachment(attachment)
	}
	if err := plane.closeRetired(); !errors.Is(err, detachErr) {
		t.Fatalf("retry detach: %v", err)
	}
	if len(plane.retiredAttachments) != count || released != 0 {
		t.Fatal("retired attachment lost ownership while still attached")
	}
	fail = false
	if err := plane.closeRetired(); err != nil {
		t.Fatalf("retry failed once the kernel let go: %v", err)
	}
	if len(plane.retiredAttachments) != 0 || released != count {
		t.Fatal("retry did not release all retired attachments")
	}
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

func TestTCReclaimMatchesOnlyOwnedIdentities(t *testing.T) {
	const index = 42
	for _, c := range []struct {
		slot     int
		identity tcFilterIdentity
	}{
		{0, tcSlotFilter(0, 0, tcFilterRoleLocal)},
		{2, tcSlotFilter(2, 3, tcFilterRoleRewriteIngress)},
		{0, tcFilterIdentity{netlink.HANDLE_MIN_INGRESS, "sbifff", 0x6341}},
		{0, tcFilterIdentity{netlink.HANDLE_MIN_EGRESS, "sbo1", 0x5344}},
		{0, tcFilterIdentity{netlink.HANDLE_MIN_INGRESS, "sbc1", 0x6401}},
	} {
		filter := &netlink.BpfFilter{
			FilterAttrs: netlink.FilterAttrs{LinkIndex: index, Parent: c.identity.parent, Handle: netlink.MakeHandle(0, c.identity.handle)},
			Name:        c.identity.name,
		}
		if !tcReclaimMatches(c.slot, index, c.identity.parent, filter) {
			t.Fatalf("did not recognize owned filter %q", filter.Name)
		}
		otherHook := uint32(netlink.HANDLE_MIN_INGRESS)
		if filter.Parent == otherHook {
			otherHook = netlink.HANDLE_MIN_EGRESS
		}
		if tcReclaimMatches(c.slot+1, index, c.identity.parent, filter) ||
			tcReclaimMatches(c.slot, index+1, c.identity.parent, filter) ||
			tcReclaimMatches(c.slot, index, otherHook, filter) {
			t.Fatalf("filter %q matched another slot, link or hook", filter.Name)
		}
		filter.Handle++
		if tcReclaimMatches(c.slot, index, c.identity.parent, filter) {
			t.Fatalf("filter %q matched with a foreign handle", filter.Name)
		}
	}
}
