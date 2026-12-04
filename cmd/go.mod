module github.com/xgo-dev/llgo2/cmd

go 1.27.0

require (
	github.com/xgo-dev/llgo2 v0.0.0-00010101000000-000000000000
	github.com/xgo-dev/llgo2/backend/llvm v0.0.0-00010101000000-000000000000
	github.com/xgo-dev/llgo2/runtime v0.0.0-00010101000000-000000000000
)

replace (
	github.com/xgo-dev/llgo2 => ..
	github.com/xgo-dev/llgo2/backend/llvm => ../backend/llvm
	github.com/xgo-dev/llgo2/runtime => ../runtime
)
