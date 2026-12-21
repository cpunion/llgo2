//go:build !cgo || (!darwin && !linux)

package kova

import "github.com/xgo-dev/llgo2/target"

func HasReentrantLibKova(explicitLib string) bool {
	return false
}

func CompileRawKBCForTest(kbc []byte, spec *target.Spec, explicitLib string) error {
	return nil
}

func compileKBCInProcess(kbc []byte, kovaTarget string, optLevel int64, explicitLib string) ([]byte, bool, error) {
	return nil, false, nil
}

func resolveLibKovaPath(explicit string) string {
	return ""
}
