package main

import (
	"fmt"
)

type symbolKind byte

const (
	symText symbolKind = 'T'
)

type symbol struct {
	Addr uint64
	Type symbolKind
	Name string
}

func main() {
	sym := symbol{Name: "abc", Type: symText}
	fmt.Printf("%016x %c %s\n", sym.Addr, sym.Type, sym.Name)
}
