//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	MEBPF "github.com/metacubex/mihomo-ebpf"
	EBPFRuntime "github.com/metacubex/mihomo-ebpf/runtime"
	ECommon "github.com/metacubex/mihomo/common/ebpf"
	"github.com/metacubex/mihomo/log"

	E "github.com/metacubex/sing/common/exceptions"
)

const (
	sharedFlowMaxIdle               = 5 * time.Minute
	sharedFlowPressureMaxIdle       = 15 * time.Second
	sharedFlowPressureSweepInterval = 15 * time.Second
	sharedFlowScanContinueInterval  = time.Second
	sharedFlowSweepInterval         = 5 * time.Minute
	sharedFlowPressureEnterPercent  = 70
	sharedFlowPressureExitPercent   = 50
	sharedFlowPressureExitRounds    = 3
	sharedFlowFallbackScanBudget    = 1024
	sharedFlowReleaseFlushBudget    = 4096
)

type sharedRewrite struct {
	inbound              *Inbound
	sharedBackend        atomic.Pointer[MEBPF.SharedPacketRewriteBackend]
	dataPlane            EBPFRuntime.SharedPacketRewriteRuntime
	listeners            internalListenerSet
	sharedUDPClientTable sharedUDPClientTable
	udpWarnings          udpWarningLimiters
	tcpWarnings          warningLimiter
	mapCapacity          MEBPF.SharedPacketRewriteMapCapacity
	janitorWarnings      warningLimiter
	janitorCancel        context.CancelFunc
	janitorDone          chan struct{}
	lifecycleAccess      sync.RWMutex
	maintenanceAccess    sync.Mutex
	maintenance          ECommon.MapMaintenance
}

func newSharedRewrite(inbound *Inbound) *sharedRewrite {
	s := &sharedRewrite{inbound: inbound, mapCapacity: inbound.sharedMapCapacity()}
	options := inbound.sharedOptions
	if len(inbound.sharedBypassTags) == 0 && len(inbound.staticBypassCIDR) == 0 &&
		len(inbound.staticBypassRuleSetTags) == 0 && len(inbound.staticBypassPorts) == 0 &&
		len(options.IncludeSourceCIDR) == 0 && len(options.ExcludeSourceCIDR) == 0 &&
		len(inbound.sharedIncludeMAC) == 0 && len(inbound.sharedExcludeMAC) == 0 && !inbound.sharedBypassPrivate {
		s.mapCapacity.Bypass = 1
	}
	s.dataPlane = EBPFRuntime.NewSharedPacketRewriteRuntime(EBPFRuntime.SharedPacketRewriteRuntimeConfig{
		Priority: inbound.tcPriority,
		Hooks: EBPFRuntime.SharedPacketRewriteHooks{
			PrepareBackend:     s.prepareBackend,
			PurgeUserspaceFlow: s.purgeUDP,
			WarnFlowPurge: func(interfaceName string, err error) {
				s.janitorWarnings.warn(inbound.logWarn, "purge shared packet-rewrite state for ", interfaceName, ": ", err)
			},
		},
	})
	return s
}

func (s *sharedRewrite) Start(interfaceNames []string, hostAddresses []netip.Addr) error {
	if err := s.startListeners(); err != nil {
		return E.Errors(err, s.closeListeners())
	}
	if err := s.reconcile(interfaceNames, hostAddresses); err != nil {
		return E.Errors(err, s.Close())
	}
	if s.sharedBackendInstance() == nil {
		log.Debugln("[EBPF] shared packet-rewrite waiting for downstream interfaces: interfaces=[%s]",
			strings.Join(s.inbound.sharedOptions.Interface, ", "))
	}
	return nil
}

// Reconcile serializes the topology change and its NAT purge with UDP
// traffic, and publishes new maps atomically with respect to policy refresh.
func (s *sharedRewrite) reconcile(interfaceNames []string, hostAddresses []netip.Addr) error {
	s.lifecycleAccess.Lock()
	defer s.lifecycleAccess.Unlock()
	i := s.inbound
	i.bypassRuleSetAccess.Lock()
	err := s.dataPlane.Reconcile(interfaceNames, hostAddresses)
	s.publishBackend(s.dataPlane.Backend())
	i.bypassRuleSetAccess.Unlock()
	if s.dataPlane.State().Enabled {
		s.startFlowJanitor()
	}
	return err
}

// The runtime calls this synchronously while reconcile holds bypassRuleSetAccess.
func (s *sharedRewrite) prepareBackend() (*MEBPF.SharedPacketRewriteBackend, error) {
	i := s.inbound
	if i.bypassRuleSetNeedsRetry {
		return nil, E.New("shared bypass policy refresh pending")
	}
	policy, err := i.compileSharedRewritePolicy()
	if err != nil {
		return nil, err
	}
	redirectIPv6 := netip.Prefix{}
	if i.sharedRewriteIPv6Enabled() {
		redirectIPv6 = i.redirectIPv6Prefix
	}
	return MEBPF.PrepareSharedPacketRewrite(MEBPF.SharedPacketRewriteConfig{
		ListenerPort:                  s.listeners.selectedPort(),
		EnableTCP:                     i.enableTCP,
		EnableUDP:                     i.enableUDP,
		RedirectIPv4:                  i.redirectIPv4Prefix,
		RedirectIPv6:                  redirectIPv6,
		Policy:                        policy,
		MapCapacity:                   s.mapCapacity,
		UDPTimeout:                    i.udpTimeoutValue(),
		MandatoryIPv4:                 i.fakeIPIPv4Prefix,
		ICMPEchoReply:                 i.fakeIPICMPReply,
		ICMPEchoReplyExplicit:         true,
		PortInterceptSpecialAddresses: true,
	})
}

func (s *sharedRewrite) attachmentDescriptions() []string {
	attachments := s.dataPlane.AttachmentDiagnostics()
	descriptions := make([]string, 0, len(attachments))
	for _, a := range attachments {
		descriptions = append(descriptions, a.InterfaceName+"("+a.Mechanism+")")
	}
	return descriptions
}

func (s *sharedRewrite) startListeners() error {
	return s.listeners.start(
		s.inbound.enableTCP,
		s.inbound.enableUDP,
		s.inbound.redirectIPv4Prefix.IsValid(),
		s.inbound.sharedRewriteIPv6Enabled(),
		s.newListener,
	)
}

func (s *sharedRewrite) newListener(network string, ipv6Listener bool, port uint16) (*internalListener, error) {
	return newInternalListener(s.inbound.socketControl(ipv6Listener), network, ipv6Listener, port, s)
}

func (s *sharedRewrite) Close() error {
	if s == nil {
		return nil
	}
	s.lifecycleAccess.Lock()
	s.stopFlowJanitor()
	s.purgeUDP()
	var err error
	if s.dataPlane != nil {
		err = s.dataPlane.Close()
		s.publishBackend(s.dataPlane.Backend())
	}
	s.lifecycleAccess.Unlock()
	return E.Errors(err, s.closeListeners())
}

func (s *sharedRewrite) closeListeners() error {
	return s.listeners.close()
}

func (s *sharedRewrite) IsClosed() bool {
	return s == nil || (s.dataPlane == nil || s.dataPlane.IsClosed()) && !s.listeners.hasResources()
}

func (s *sharedRewrite) sharedBackendInstance() *MEBPF.SharedPacketRewriteBackend {
	return s.sharedBackend.Load()
}

func (s *sharedRewrite) publishBackend(backend *MEBPF.SharedPacketRewriteBackend) {
	if s.sharedBackend.Swap(backend) != backend {
		s.inbound.bypassPolicyState.refreshBackends(s.inbound.bypassPolicyBackendNames())
	}
}

// purgeUDP resets client-facing UDP state after the attachment set changes.
func (s *sharedRewrite) purgeUDP() {
	s.releaseFlows(s.sharedUDPClientTable.expire(0, true))
}

func (s *sharedRewrite) acceptWarn(message ...any) {
	s.udpWarnings.accept.warn(s.inbound.logWarn, message...)
}

func (s *sharedRewrite) packetWarn(message ...any) {
	s.udpWarnings.packetInfo.warn(s.inbound.logWarn, message...)
}

// Reconcile and Close serialize janitor ownership with lifecycleAccess.
func (s *sharedRewrite) startFlowJanitor() {
	if s.janitorCancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.janitorCancel = cancel
	s.janitorDone = done
	backend := s.sharedBackendInstance()
	go s.runFlowJanitor(ctx, done, backend)
	log.Debugln("[EBPF] shared packet-rewrite active: attachments=[%s], redirect_listener_port=%d, dns_mode=%s, ipv6=%v, bypass_private_address=%v, source_cidr={include:%d, exclude:%d}, source_mac={include:%d, exclude:%d}",
		strings.Join(s.attachmentDescriptions(), ", "), s.listeners.selectedPort(), s.inbound.sharedDNSMode,
		s.inbound.sharedRewriteIPv6Enabled(), s.inbound.sharedBypassPrivate,
		len(s.inbound.sharedOptions.IncludeSourceCIDR), len(s.inbound.sharedOptions.ExcludeSourceCIDR),
		len(s.inbound.sharedIncludeMAC), len(s.inbound.sharedExcludeMAC))
}

func (s *sharedRewrite) stopFlowJanitor() {
	if s.janitorCancel == nil {
		return
	}
	cancel := s.janitorCancel
	done := s.janitorDone
	s.janitorCancel = nil
	s.janitorDone = nil
	cancel()
	<-done
}

func (s *sharedRewrite) runFlowJanitor(ctx context.Context, done chan<- struct{}, backend *MEBPF.SharedPacketRewriteBackend) {
	defer close(done)
	if backend == nil {
		return
	}
	runSharedFlowJanitor(ctx, sharedFlowMaintenanceBackend{s, backend}, func() bool {
		return s.dataPlane.State().Enabled
	}, func(message ...any) {
		s.janitorWarnings.warn(s.inbound.logWarn, message...)
	})
}

type sharedFlowMaintenanceBackend struct {
	owner *sharedRewrite
	*MEBPF.SharedPacketRewriteBackend
}

func (b sharedFlowMaintenanceBackend) SweepOrphanedFlows(idle time.Duration, budget uint32) (MEBPF.SharedPacketRewriteSweepResult, error) {
	result, err := b.SharedPacketRewriteBackend.SweepOrphanedFlows(idle, budget)
	b.owner.maintenanceAccess.Lock()
	defer b.owner.maintenanceAccess.Unlock()
	m := &b.owner.maintenance
	m.Name, m.UpdatedAt = "sb_sh_orig", time.Now()
	m.Capacity = b.MapCapacity().Proxy
	m.Passes++
	m.Scanned += uint64(result.Scanned)
	m.Removed += uint64(result.Removed)
	m.Complete, m.UsageKnown = result.Complete && err == nil, result.UsageKnown && err == nil
	if m.UsageKnown {
		m.Entries = result.Usage.Entries
	}
	m.LastError = ""
	if err != nil {
		m.Failures++
		m.LastError = err.Error()
	}
	return result, err
}

func (s *sharedRewrite) mapMaintenance() []ECommon.MapMaintenance {
	s.maintenanceAccess.Lock()
	defer s.maintenanceAccess.Unlock()
	if s.maintenance.Passes == 0 {
		return nil
	}
	return []ECommon.MapMaintenance{s.maintenance}
}

type sharedFlowJanitorBackend interface {
	NextFlowReleaseDelay(time.Time) (time.Duration, bool)
	FlushReleasedFlows(time.Time, uint32) (uint32, error)
	FlowWake() <-chan struct{}
	KnownFlowUsage() MEBPF.MapUsage
	TokenReservationFailures() (uint64, error)
	SweepOrphanedFlows(time.Duration, uint32) (MEBPF.SharedPacketRewriteSweepResult, error)
}

func runSharedFlowJanitor(ctx context.Context, backend sharedFlowJanitorBackend, attached func() bool, warn func(...any)) {
	sweepTimer := time.NewTimer(sharedFlowSweepInterval)
	sweepTimerChannel := sweepTimer.C
	var pressureTimer *time.Timer
	var pressureTimerChannel <-chan time.Time
	scanInProgress := false
	resetPressureTimer := func(active bool) {
		if !active {
			if pressureTimer != nil {
				if !pressureTimer.Stop() {
					select {
					case <-pressureTimer.C:
					default:
					}
				}
			}
			pressureTimerChannel = nil
			return
		}
		delay := sharedFlowPressureSweepInterval
		if scanInProgress {
			delay = sharedFlowScanContinueInterval
		}
		if pressureTimer == nil {
			pressureTimer = time.NewTimer(delay)
		} else {
			if !pressureTimer.Stop() {
				select {
				case <-pressureTimer.C:
				default:
				}
			}
			pressureTimer.Reset(delay)
		}
		pressureTimerChannel = pressureTimer.C
	}
	var releaseTimer *time.Timer
	var releaseTimerChannel <-chan time.Time
	resetReleaseTimer := func(backend sharedFlowJanitorBackend) {
		delay, available := backend.NextFlowReleaseDelay(time.Now())
		if !available {
			if releaseTimer != nil {
				releaseTimer.Stop()
			}
			releaseTimerChannel = nil
			return
		}
		if releaseTimer == nil {
			releaseTimer = time.NewTimer(delay)
		} else {
			if !releaseTimer.Stop() {
				select {
				case <-releaseTimer.C:
				default:
				}
			}
			releaseTimer.Reset(delay)
		}
		releaseTimerChannel = releaseTimer.C
	}
	defer func() {
		if releaseTimer != nil {
			releaseTimer.Stop()
		}
		if pressureTimer != nil {
			pressureTimer.Stop()
		}
	}()
	pressure := false
	knownPressure := false
	belowExitRounds := 0
	var lastReservationFailures uint64
	resetSweepTimer := func() {
		if !sweepTimer.Stop() {
			select {
			case <-sweepTimer.C:
			default:
			}
		}
		sweepTimer.Reset(sharedFlowSweepInterval)
		sweepTimerChannel = sweepTimer.C
	}
	defer sweepTimer.Stop()
	for {
		sweepRequested := false
		select {
		case <-ctx.Done():
			return
		case <-sweepTimerChannel:
			sweepRequested = true
		case <-pressureTimerChannel:
			sweepRequested = true
		case <-backend.FlowWake():
			resetReleaseTimer(backend)
			knownPressure, sweepRequested = updateSharedFlowWakeState(
				pressure,
				knownPressure,
				scanInProgress,
				backend.KnownFlowUsage(),
			)
			// Flow churn must not bypass the maintenance budget or keep
			// postponing its timer. Releases still get their own deadline.
			if !sweepRequested || pressureTimerChannel != nil {
				continue
			}
		case <-releaseTimerChannel:
		}
		now := time.Now()
		if !sweepRequested {
			_, flushErr := backend.FlushReleasedFlows(now, sharedFlowReleaseFlushBudget)
			if flushErr != nil {
				warn("flush released shared-network flows: ", flushErr)
			}
			resetReleaseTimer(backend)
			continue
		}
		if !attached() {
			pressure = false
			knownPressure = false
			belowExitRounds = 0
			scanInProgress = false
			resetSweepTimer()
			resetPressureTimer(false)
			continue
		}
		reservationPressure := false
		reservationFailures, failureErr := backend.TokenReservationFailures()
		if failureErr != nil {
			warn("read shared-network token reservation failures: ", failureErr)
		} else {
			reservationPressure = reservationFailures > lastReservationFailures
			lastReservationFailures = reservationFailures
		}
		maxIdle := sharedFlowMaxIdle
		if pressure || knownPressure || reservationPressure {
			maxIdle = sharedFlowPressureMaxIdle
		}
		result, err := backend.SweepOrphanedFlows(maxIdle, sharedFlowFallbackScanBudget)
		if err != nil {
			if reservationPressure || knownPressure {
				pressure = true
			}
			warn("sweep orphaned shared-network flows: ", err)
		} else {
			scanInProgress = !result.Complete
			if !result.Complete {
				resetSweepTimer()
				resetPressureTimer(true)
				continue
			}
			entered, exited := false, false
			pressure, belowExitRounds, entered, exited = updateSharedFlowPressure(
				pressure,
				belowExitRounds,
				result.Usage,
			)
			if reservationPressure {
				pressure = true
				belowExitRounds = 0
			}
			if entered {
				log.Warnln("[EBPF] shared-network proxy map pressure: state=%d/%d, max_idle=%s",
					result.Usage.Entries, result.Usage.Capacity, sharedFlowPressureMaxIdle)
			} else if exited {
				log.Infoln("[EBPF] shared-network proxy map pressure cleared: state=%d/%d, sweep_interval=%s",
					result.Usage.Entries, result.Usage.Capacity, sharedFlowSweepInterval)
			}
		}
		resetPressureTimer(pressure || scanInProgress)
		resetSweepTimer()
	}
}

func updateSharedFlowWakeState(pressure, knownPressure, scanInProgress bool, usage MEBPF.MapUsage) (bool, bool) {
	if !knownPressure {
		knownPressure = flowUsagePressure(false, usage)
	} else if !flowUsagePressure(true, usage) {
		knownPressure = false
	}
	return knownPressure, pressure || knownPressure || scanInProgress
}

func flowUsagePressure(active bool, usage MEBPF.MapUsage) bool {
	if active {
		return EBPFRuntime.MapUsageAbovePercent(usage, sharedFlowPressureExitPercent)
	}
	return EBPFRuntime.MapUsageAtLeastPercent(usage, sharedFlowPressureEnterPercent)
}

func updateSharedFlowPressure(active bool, belowExitRounds int, usage MEBPF.MapUsage) (bool, int, bool, bool) {
	active, rounds, entered, exited := EBPFRuntime.UpdateMapPressure(
		active,
		uint32(belowExitRounds),
		usage,
		EBPFRuntime.MapPressureHysteresis{
			EnterPercent: sharedFlowPressureEnterPercent,
			ExitPercent:  sharedFlowPressureExitPercent,
			ExitRounds:   sharedFlowPressureExitRounds,
		},
	)
	return active, int(rounds), entered, exited
}
