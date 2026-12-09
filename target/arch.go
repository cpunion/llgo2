package target

import (
	"fmt"
	"os"
	"strings"
)

// ApplyArchEnv validates and applies standard Go architecture environment
// variables (GOAMD64, GOARM64, GOARM, GO386) onto s when set in the process
// environment.
func ApplyArchEnv(s *Spec) error {
	if s == nil {
		return nil
	}
	switch s.GOARCH {
	case "amd64":
		v := strings.TrimSpace(os.Getenv("GOAMD64"))
		if v == "" {
			return nil
		}
		switch v {
		case "v1":
		case "v2":
			s.Features = appendFeature(s.Features, "+cx16,+lahfsahf,+popcnt,+sse3,+sse4.1,+sse4.2,+ssse3")
		case "v3":
			s.Features = appendFeature(s.Features, "+avx,+avx2,+bmi,+bmi2,+f16c,+fma,+lzcnt,+movbe,+xsave")
		case "v4":
			s.Features = appendFeature(s.Features, "+avx512f,+avx512bw,+avx512cd,+avx512dq,+avx512vl")
		default:
			return fmt.Errorf("target: invalid GOAMD64=%q (expected v1, v2, v3, or v4)", v)
		}
	case "arm64":
		v := strings.TrimSpace(os.Getenv("GOARM64"))
		if v == "" {
			return nil
		}
		parts := strings.Split(v, ",")
		base := parts[0]
		switch base {
		case "v8.0", "v8.1", "v8.2", "v8.3", "v8.4", "v8.5", "v8.6", "v8.7", "v8.8", "v8.9",
			"v9.0", "v9.1", "v9.2", "v9.3", "v9.4", "v9.5":
			if base != "v8.0" {
				s.Features = appendFeature(s.Features, "+"+base+"a")
			}
		default:
			return fmt.Errorf("target: invalid GOARM64=%q", v)
		}
		for _, opt := range parts[1:] {
			switch opt {
			case "lse":
				s.Features = appendFeature(s.Features, "+lse")
			case "crypto":
				s.Features = appendFeature(s.Features, "+crypto")
			default:
				return fmt.Errorf("target: invalid GOARM64 modifier %q", opt)
			}
		}
	case "arm":
		v := strings.TrimSpace(os.Getenv("GOARM"))
		if v == "" {
			return nil
		}
		parts := strings.Split(v, ",")
		switch parts[0] {
		case "5", "6", "7":
		default:
			return fmt.Errorf("target: invalid GOARM=%q (expected 5, 6, or 7)", v)
		}
	case "386":
		v := strings.TrimSpace(os.Getenv("GO386"))
		if v == "" {
			return nil
		}
		switch v {
		case "sse2":
			s.Features = appendFeature(s.Features, "+sse2")
		case "softfloat":
			s.Features = appendFeature(s.Features, "-sse,-sse2")
		default:
			return fmt.Errorf("target: invalid GO386=%q (expected sse2 or softfloat)", v)
		}
	}
	return nil
}

func appendFeature(cur, add string) string {
	if cur == "" {
		return add
	}
	return cur + "," + add
}
