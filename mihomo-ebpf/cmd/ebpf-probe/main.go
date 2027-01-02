//go:build with_ebpf && (linux || android)

package main

import (
	"flag"
	"fmt"
	"os"

	MEBPF "github.com/metacubex/mihomo-ebpf"
)

func main() { os.Exit(run()) }

func run() int {
	mode := flag.String("mode", "all", "probe local, shared, or all paths")
	local := flag.String("local-data-plane", "", "local backend: cgroup or socket_assign (default cgroup)")
	shared := flag.String("shared-data-plane", "", "shared backend: packet_rewrite or socket_assign (default packet_rewrite)")
	cgroup := flag.String("cgroup", "", "cgroup v2 path (default: current process cgroup)")
	localInterface := flag.String("local-interface", "", "interface for the local TC probe (default: detected route)")
	verify := flag.Bool("verify-object-load", true, "load and close required objects without attaching them")
	flag.Parse()
	report, err := MEBPF.ProbeKernel(MEBPF.KernelProbeOptions{
		Mode: MEBPF.KernelProbeMode(*mode), LocalDataPlane: MEBPF.KernelProbeDataPlane(*local),
		SharedDataPlane: MEBPF.KernelProbeDataPlane(*shared), CgroupPath: *cgroup,
		LocalInterface: *localInterface, VerifyObjectLoad: *verify,
	})
	if err == nil {
		err = MEBPF.WriteKernelProbeReport(os.Stdout, report)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if report.RequiredIssues() != 0 {
		return 1
	}
	return 0
}
