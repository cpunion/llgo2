package main

type workload struct {
	Name string
	Src  string
}

var sizeAndBuildWorkloads = []workload{
	{
		Name: "println",
		Src: `package main

const buildRev = 1

func main() {
	println("hello", 42+buildRev-buildRev)
}
`,
	},
	{
		Name: "fmt-literal",
		Src: `package main

import "fmt"

const buildRev = 1

func main() {
	_ = buildRev
	fmt.Printf("hello world\n")
}
`,
	},
	{
		Name: "fmt-scalars",
		Src: `package main

import "fmt"

const buildRev = 1

func main() {
	_ = buildRev
	fmt.Printf("%d %d %t %s %g %g\n", -17, uint64(42), true, "lab", 1.25, 2+3i)
}
`,
	},
	{
		Name: "fmt-struct",
		Src: `package main

import "fmt"

const buildRev = 1

type reading struct {
	Tick  int32
	Seen  [2]bool
	Owner string
}

func main() {
	_ = buildRev
	r := reading{Tick: 9, Seen: [2]bool{true, false}, Owner: "sensor"}
	fmt.Println(r)
}
`,
	},
	{
		Name: "json-struct",
		Src: `package main

import (
	"encoding/json"
	"fmt"
)

const buildRev = 1

type User struct {
	Name   string   ` + "`json:\"name\"`" + `
	Age    int      ` + "`json:\"age\"`" + `
	Score  float64  ` + "`json:\"score\"`" + `
	Active bool     ` + "`json:\"active\"`" + `
	Tags   []string ` + "`json:\"tags,omitempty\"`" + `
}

func main() {
	_ = buildRev
	u := User{Name: "alice", Age: 30, Score: 99.5, Active: true, Tags: []string{"go", "llgo2"}}
	raw, err := json.Marshal(u)
	if err != nil {
		panic(err)
	}
	var u2 User
	if err := json.Unmarshal(raw, &u2); err != nil {
		panic(err)
	}
	fmt.Printf("%s %d %g %t\n", u2.Name, u2.Age, u2.Score, u2.Active)
}
`,
	},
	{
		Name: "binary-fixed",
		Src: `package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

const buildRev = 1

type Header struct {
	Magic uint16
	Flags int32
	Tag   [4]byte
	Value float64
}

func main() {
	_ = buildRev
	h := Header{Magic: 0x1234, Flags: -77, Tag: [4]byte{'L', 'L', 'G', 'O'}, Value: 12.5}
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, h); err != nil {
		panic(err)
	}
	var h2 Header
	if err := binary.Read(&buf, binary.LittleEndian, &h2); err != nil {
		panic(err)
	}
	fmt.Printf("sz=%d magic=%x flags=%d val=%g\n", binary.Size(h), h2.Magic, h2.Flags, h2.Value)
}
`,
	},
	{
		Name: "compute",
		Src: `package main

const buildRev = 1

func fib(n int) int {
	if n < 2 {
		return n
	}
	return fib(n-1) + fib(n-2)
}

func main() {
	_ = buildRev
	println(fib(28))
}
`,
	},
	{
		Name: "http-json",
		Src: `package main

import (
	"encoding/json"
	"net/http"
	"strings"
)

const buildRev = 1

type Resp struct {
	OK   bool   ` + "`json:\"ok\"`" + `
	Path string ` + "`json:\"path\"`" + `
	Rev  int    ` + "`json:\"rev\"`" + `
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := json.Marshal(Resp{OK: true, Path: r.URL.Path, Rev: buildRev})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	})
	req, err := http.NewRequest("GET", "http://example.com/health?ok=1", strings.NewReader(""))
	if err != nil {
		panic(err)
	}
	_, pattern := mux.Handler(req)
	println(pattern, req.URL.Query().Get("ok"))
}
`,
	},
}

var runtimeWorkloads = []workload{
	{
		Name: "compute-100m",
		Src: `package main

func fib(n int) int {
	if n < 2 {
		return n
	}
	return fib(n-1) + fib(n-2)
}

func sumSlice(xs []int) int {
	total := 0
	for i := 0; i < len(xs); i++ {
		total += xs[i]
	}
	return total
}

func main() {
	xs := make([]int, 100000)
	for i := range xs {
		xs[i] = i*3 + 1
	}
	acc := 0
	for r := 0; r < 1000; r++ {
		acc += sumSlice(xs)
	}
	println(fib(35), acc)
}
`,
	},
	{
		Name: "sort-50k",
		Src: `package main

import "sort"

func main() {
	n := 50000
	a := make([]int, n)
	x := uint64(123456789)
	for i := 0; i < n; i++ {
		x = x*6364136223846793005 + 1442695040888963407
		a[i] = int(x >> 33)
	}
	sort.Ints(a)
	println(a[0], a[n/2], a[n-1])
}
`,
	},
	{
		Name: "pingpong-50k",
		Src: `package main

func main() {
	ping := make(chan int)
	pong := make(chan int)
	go func() {
		for i := 0; i < 50000; i++ {
			v := <-ping
			pong <- v + 1
		}
	}()
	v := 0
	for i := 0; i < 50000; i++ {
		ping <- v
		v = <-pong
	}
	println(v)
}
`,
	},
	{
		Name: "json-5k",
		Src: `package main

import "encoding/json"

type Item struct {
	ID     int      ` + "`json:\"id\"`" + `
	Name   string   ` + "`json:\"name\"`" + `
	Score  float64  ` + "`json:\"score\"`" + `
	Active bool     ` + "`json:\"active\"`" + `
	Tags   []string ` + "`json:\"tags\"`" + `
}

func main() {
	in := Item{ID: 42, Name: "llgo2-bench", Score: 99.5, Active: true, Tags: []string{"go", "llvm", "fast"}}
	check := 0
	for i := 0; i < 5000; i++ {
		b, err := json.Marshal(in)
		if err != nil {
			panic(err)
		}
		var out Item
		if err := json.Unmarshal(b, &out); err != nil {
			panic(err)
		}
		check += len(b) + out.ID
	}
	println(check)
}
`,
	},
	{
		Name: "binary-100k",
		Src: `package main

import (
	"bytes"
	"encoding/binary"
)

type Packet struct {
	Magic uint16
	Flags int32
	Seq   uint64
	Val   float64
}

func main() {
	in := Packet{Magic: 0xBEEF, Flags: -42, Seq: 12345678, Val: 3.5}
	var buf bytes.Buffer
	var out Packet
	var sum uint64
	for i := 0; i < 100000; i++ {
		buf.Reset()
		in.Seq = uint64(i)
		if err := binary.Write(&buf, binary.LittleEndian, in); err != nil {
			panic(err)
		}
		if err := binary.Read(&buf, binary.LittleEndian, &out); err != nil {
			panic(err)
		}
		sum += out.Seq + uint64(out.Magic)
	}
	println(sum)
}
`,
	},
}
