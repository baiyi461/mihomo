//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"strconv"
	"strings"

	MEBPF "github.com/metacubex/mihomo-ebpf"
)

func formatUIDRanges(ranges []MEBPF.UIDRange) string {
	if len(ranges) == 0 {
		return "[]"
	}
	var builder strings.Builder
	builder.WriteByte('[')
	for index, uidRange := range ranges {
		if index > 0 {
			builder.WriteByte(',')
		}
		builder.WriteString(strconv.FormatUint(uint64(uidRange.Start), 10))
		if uidRange.Start != uidRange.End {
			builder.WriteByte('-')
			builder.WriteString(strconv.FormatUint(uint64(uidRange.End), 10))
		}
	}
	builder.WriteByte(']')
	return builder.String()
}
