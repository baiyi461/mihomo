//go:build with_ebpf && (linux || android)

package runtime

import (
	"errors"
	"io"
	"strconv"
	"strings"

	commonEBPF "github.com/metacubex/mihomo-ebpf"
	"github.com/metacubex/mihomo-ebpf/internal/ownership"
	"github.com/sagernet/netlink"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

// acquireTCInterfaceLock takes one of the interface's instance slots and
// reclaims the clsact filters a dead holder of the same slot left behind. Slot 0
// keeps the historical lock name so extracted, in-tree and pre-multi-instance
// builds, which all use it exclusively, never share their filter names with a
// slot of this build.
func tcInterfaceSlotName(interfaceIndex, slot int) string {
	// The in-tree packet-rewrite backend uses these same filter identities.
	// Share its lease so neither implementation reclaims the other's filters.
	return ownership.InstanceSlotName("@sing-box-ebpf-tc-"+strconv.Itoa(interfaceIndex), slot)
}

func acquireTCInterfaceLock(interfaceName string, interfaceIndex int) (*ownership.InstanceSlot, error) {
	slot, err := ownership.AcquireInstanceSlot(func(slot int) string {
		return tcInterfaceSlotName(interfaceIndex, slot)
	})
	if err != nil {
		if errors.Is(err, ownership.ErrInstanceSlotsExhausted) {
			return nil, E.New("interface ", interfaceName, " is already managed by ", ownership.MaxInstanceSlots, " sing-ebpf runtimes")
		}
		return nil, E.Cause(err, "lock TC eBPF interface ", interfaceName)
	}
	if err = reclaimTCSlotFilters(interfaceIndex, slot.Index()); err != nil {
		return nil, E.Errors(E.Cause(err, "reclaim stale TC filters on interface ", interfaceName), slot.Close())
	}
	return slot, nil
}

// tcLockSlot is the instance slot an interface lock holds. Test doubles that
// are not slots behave as slot 0.
func tcLockSlot(lock io.Closer) int {
	slot, loaded := lock.(interface{ Index() int })
	if !loaded || slot == nil {
		return 0
	}
	return slot.Index()
}

type tcFilterRole uint8

const (
	tcFilterRoleLocal tcFilterRole = iota
	tcFilterRoleShared
	tcFilterRoleLocalICMP
	tcFilterRoleSharedICMP
	tcFilterRoleRewriteIngress
	tcFilterRoleRewriteEgress
	tcFilterRoleRewriteICMP
	tcFilterRoleCount
)

// tcFilterIdentity is the kernel identity of one sing-ebpf clsact filter.
type tcFilterIdentity struct {
	parent uint32
	name   string
	handle uint16
}

// tcLegacyFilterIdentities are the names and handles of slot 0, generation 0.
// They are the ones single-instance builds used, so a slot-0 owner reclaims and
// health-checks exactly what such a build leaves behind.
var tcLegacyFilterIdentities = [tcFilterRoleCount]tcFilterIdentity{
	tcFilterRoleLocal:          {netlink.HANDLE_MIN_EGRESS, "sb_tc_local", tcLocalFilterHandle},
	tcFilterRoleShared:         {netlink.HANDLE_MIN_INGRESS, "sb_tc_shared", tcSharedFilterHandle},
	tcFilterRoleLocalICMP:      {netlink.HANDLE_MIN_EGRESS, "sb_icmp_local", tcLocalICMPReplyFilterHandle},
	tcFilterRoleSharedICMP:     {netlink.HANDLE_MIN_INGRESS, "sb_icmp_shared", tcSharedICMPReplyFilterHandle},
	tcFilterRoleRewriteIngress: {netlink.HANDLE_MIN_INGRESS, "sb_share_in", sharedRewriteIngressFilterHandle},
	tcFilterRoleRewriteEgress:  {netlink.HANDLE_MIN_EGRESS, "sb_share_out", sharedRewriteEgressFilterHandle},
	tcFilterRoleRewriteICMP:    {netlink.HANDLE_MIN_INGRESS, "sb_icmp_share", sharedRewriteICMPFilterHandle},
}

// tcSlotFilterHandleBase starts the handle range of every other slot and
// generation. Older builds gave make-before-break packet-rewrite filters
// handles of up to 0x6348, so the range starts above that.
const tcSlotFilterHandleBase = 0x7000

// tcFilterGenerations bounds the make-before-break generations of one slot.
const tcFilterGenerations = 16

// tcSlotFilter names a filter by the interface slot that owns it, the
// generation of a make-before-break replacement, and its role. Two instances
// on one interface hold different slots and therefore never touch each other's
// filters, and two attachments of one slot that have filters at the same time
// use different generations.
func tcSlotFilter(slot int, generation int, role tcFilterRole) tcFilterIdentity {
	identity := tcLegacyFilterIdentities[role]
	if slot == 0 && generation == 0 {
		return identity
	}
	identity.name += "." + strconv.FormatUint(uint64(slot), 16)
	if generation != 0 {
		identity.name += "g" + strconv.FormatUint(uint64(generation), 16)
	}
	identity.handle = uint16(tcSlotFilterHandleBase | slot<<8 | generation<<4 | int(role))
	return identity
}

// Single-instance builds owned slot zero and offset their temporary filter
// handles by the same sequence encoded in the filter name.
func tcReclaimMatches(slot, linkIndex int, parent uint32, filter *netlink.BpfFilter) bool {
	if tcCleanupMatches(slot, linkIndex, parent, filter) {
		return true
	}
	if slot != 0 || filter == nil || filter.LinkIndex != linkIndex || filter.Parent != parent {
		return false
	}
	name := filter.Name
	if len(name) < 4 || len(name) > 6 || !strings.HasPrefix(name, "sb") {
		return false
	}
	sequence, err := strconv.ParseUint(name[3:], 16, 12)
	if err != nil || sequence == 0 || strconv.FormatUint(sequence, 16) != name[3:] {
		return false
	}
	var base uint16
	switch name[2] {
	case 'i':
		base = sharedRewriteIngressFilterHandle
	case 'o':
		base = sharedRewriteEgressFilterHandle
	case 'c':
		base = 0x6400
	default:
		return false
	}
	wantParent := uint32(netlink.HANDLE_MIN_INGRESS)
	if name[2] == 'o' {
		wantParent = netlink.HANDLE_MIN_EGRESS
	}
	return parent == wantParent && filter.Handle == netlink.MakeHandle(0, base+uint16(sequence))
}

// PurgeStaleTCFilters reclaims orphaned clsact filters, including on interfaces
// that the caller will not attach to. A slot held by another runtime is skipped.
func PurgeStaleTCFilters() error {
	devices, err := netlink.LinkList()
	if err != nil {
		return err
	}
	var purgeErr error
	for _, device := range devices {
		index := device.Attrs().Index
		name := func(slot int) string { return tcInterfaceSlotName(index, slot) }
		for indexSlot := range ownership.MaxInstanceSlots {
			slot, err := ownership.AcquireInstanceSlotAt(name, indexSlot)
			if errors.Is(err, ownership.ErrInstanceSlotBusy) {
				continue
			}
			if err != nil {
				purgeErr = E.Errors(purgeErr, err)
				continue
			}
			purgeErr = E.Errors(purgeErr, reclaimTCSlotFilters(index, indexSlot), slot.Close())
		}
	}
	return purgeErr
}

// reclaimTCSlotFilters removes the clsact filters a previous holder of slot
// left on the interface. The caller holds the slot, so no live instance owns
// them.
func reclaimTCSlotFilters(interfaceIndex int, slot int) error {
	device, err := netlink.LinkByIndex(interfaceIndex)
	if err != nil {
		if tcLinkNotFound(err) {
			return nil
		}
		return err
	}
	for _, parent := range []uint32{netlink.HANDLE_MIN_INGRESS, netlink.HANDLE_MIN_EGRESS} {
		filters, err := netlink.FilterList(device, parent)
		if err != nil {
			if tcFilterListAbsent(err) {
				continue
			}
			return err
		}
		for _, filter := range filters {
			bpfFilter, isBPF := filter.(*netlink.BpfFilter)
			if !isBPF || !tcReclaimMatches(slot, interfaceIndex, parent, bpfFilter) {
				continue
			}
			if err = detachTCFilter(bpfFilter); err != nil {
				return err
			}
		}
	}
	return nil
}

// tcFilterListAbsent covers a filter, qdisc or interface that is already gone.
func tcFilterListAbsent(err error) bool {
	return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENODEV) ||
		errors.Is(err, unix.ESRCH) || errors.Is(err, unix.EINVAL)
}

func attachTCFilter(
	link netlink.Link,
	parent uint32,
	programFD int,
	programName string,
	handle uint16,
	priority uint16,
) (*netlink.BpfFilter, error) {
	if programFD < 0 {
		return nil, E.New("TC eBPF program is unavailable")
	}
	filters, err := netlink.FilterList(link, parent)
	if err != nil {
		return nil, err
	}
	filterHandle := netlink.MakeHandle(0, handle)
	for _, existing := range filters {
		bpfFilter, isBPF := existing.(*netlink.BpfFilter)
		if isBPF && bpfFilter.Name == programName {
			if err = netlink.FilterDel(existing); err != nil && !errors.Is(err, unix.ENOENT) {
				return nil, err
			}
			continue
		}
		if existing.Attrs().Handle == filterHandle {
			return nil, E.New("TC filter handle conflict on ", link.Attrs().Name)
		}
	}
	filter := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: link.Attrs().Index,
			Parent:    parent,
			Handle:    filterHandle,
			Priority:  priority,
			Protocol:  unix.ETH_P_ALL,
		},
		Fd:           programFD,
		Name:         programName,
		DirectAction: true,
	}
	if err = netlink.FilterAdd(filter); err != nil {
		return nil, err
	}
	return filter, nil
}

func tcFilterAttached(
	link netlink.Link,
	parent uint32,
	programName string,
	handle uint16,
	priority uint16,
) (bool, error) {
	filters, err := netlink.FilterList(link, parent)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENODEV) || errors.Is(err, unix.ESRCH) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	filterHandle := netlink.MakeHandle(0, handle)
	for _, existing := range filters {
		bpfFilter, isBPF := existing.(*netlink.BpfFilter)
		if !isBPF {
			continue
		}
		attributes := bpfFilter.Attrs()
		if attributes.Handle == filterHandle &&
			attributes.Priority == priority &&
			bpfFilter.Name == programName &&
			bpfFilter.DirectAction {
			return true, nil
		}
	}
	return false, nil
}

func detachTCFilter(filter *netlink.BpfFilter) error {
	if filter == nil {
		return nil
	}
	err := netlink.FilterDel(filter)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENODEV) || errors.Is(err, unix.ESRCH) {
		return nil
	}
	if errors.Is(err, unix.EINVAL) {
		// The kernel returns EINVAL instead of ENOENT when the parent clsact
		// qdisc is already gone (netd flushes it on interface refreshes).
		// The filter cannot survive its qdisc, so treat the deletion as done
		// once a fresh filter listing confirms it is absent.
		link, linkErr := netlink.LinkByIndex(filter.LinkIndex)
		if tcLinkNotFound(linkErr) {
			return nil
		}
		if linkErr != nil {
			return errors.Join(err, linkErr)
		}
		attached, checkErr := tcFilterAttached(link, filter.Parent, filter.Name, uint16(filter.Handle&0xffff), filter.Priority)
		if tcFilterListAbsent(checkErr) {
			return nil
		}
		if checkErr != nil {
			return errors.Join(err, checkErr)
		}
		if !attached {
			return nil
		}
	}
	return err
}

func ensureTCClsact(link netlink.Link) error {
	qdiscs, err := netlink.QdiscList(link)
	if err != nil {
		return err
	}
	for _, qdisc := range qdiscs {
		if qdisc.Type() == "clsact" {
			return nil
		}
	}
	qdisc := &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: link.Attrs().Index,
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_CLSACT,
		},
		QdiscType: "clsact",
	}
	if err = netlink.QdiscAdd(qdisc); err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	return nil
}

func tcLinkNotFound(err error) bool {
	if errors.Is(err, unix.ENODEV) || errors.Is(err, unix.ENOENT) {
		return true
	}
	var linkNotFoundError netlink.LinkNotFoundError
	return errors.As(err, &linkNotFoundError)
}

func tcLinkFraming(link netlink.Link) (commonEBPF.TCLinkFraming, error) {
	if link == nil || link.Attrs() == nil {
		return commonEBPF.TCLinkFramingUnsupported, E.New("invalid TC eBPF interface")
	}
	attributes := link.Attrs()
	framing := commonEBPF.ClassifyTCLinkFraming(attributes.EncapType, len(attributes.HardwareAddr))
	if framing == commonEBPF.TCLinkFramingUnsupported {
		return framing, E.New(
			"TC eBPF interface ", attributes.Name,
			" has unsupported link encapsulation ", attributes.EncapType,
		)
	}
	return framing, nil
}
