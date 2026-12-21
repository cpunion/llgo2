//go:build !cgo || (!darwin && !linux)

package kova

import "github.com/xgo-dev/llgo2/target"

type cKBCBuf struct {
	size int64
}

func allocCKBCBuf(b []byte) cKBCBuf {
	return cKBCBuf{size: int64(len(b))}
}

func freeCKBCBuf(c cKBCBuf) {}

func loadLibKova(explicit string) bool {
	return false
}

func HasReentrantLibKova(explicitLib string) bool {
	return false
}

func HasThinLTOLibKova(explicitLib string) bool {
	return false
}

func CompileRawKBCForTest(kbc []byte, spec *target.Spec, explicitLib string) error {
	return nil
}

func compileKBCInProcess(kbc []byte, kovaTarget string, optLevel int64, explicitLib string) ([]byte, bool, error) {
	return nil, false, nil
}

func thinLTOSummaryInProcess(kbc []byte, explicitLib string) ([]byte, bool, error) {
	return nil, false, nil
}

func compileKBCThinLTOInProcess(kbc []byte, peers []cKBCBuf, kovaTarget string, optLevel int64, explicitLib string) ([]byte, bool, error) {
	return nil, false, nil
}

func resolveLibKovaPath(explicit string) string {
	return ""
}
