package main

import (
	"fmt"
	"os"
	"regexp"
)

var reEnv = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)`)

func expandEnv(s string) string {
	return reEnv.ReplaceAllStringFunc(s, func(m string) string {
		key := m[1:]
		if len(key) >= 2 && key[0] == '{' && key[len(key)-1] == '}' {
			key = key[1 : len(key)-1]
		}
		return os.Getenv(key)
	})
}

func main() {
	os.Setenv("LLGO_CMPTEST_FOO", "hello")
	os.Setenv("LLGO_CMPTEST_BAR", "world")
	fmt.Println(expandEnv("$LLGO_CMPTEST_FOO ${LLGO_CMPTEST_BAR}!"))
}
