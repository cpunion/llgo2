package main

type Pair struct {
	A int32
	B int32
}

// runDemo exercises stackless goroutines + unbuffered channel ping-pong
// alongside Go maps and slices on Wasm32 with zero Binaryen Asyncify.
//
//export run_demo
func runDemo() int32 {
	// 1. Stackless goroutine + unbuffered channel ping-pong.
	ch := make(chan int32)
	go func() {
		v := <-ch
		ch <- v * 2
	}()
	ch <- 21
	coroRes := <-ch // 42

	// 2. String-keyed and struct-keyed maps on wasm32.
	ms := make(map[string]int32)
	ms["alpha"] = 10
	ms["beta"] = 20
	ms["gamma"] = 30
	delete(ms, "beta")
	var strSum int32
	for _, v := range ms {
		strSum += v // 40
	}

	mp := make(map[Pair]int32)
	mp[Pair{1, 2}] = 100
	mp[Pair{3, 4}] = 200
	pairSum := mp[Pair{1, 2}] + mp[Pair{3, 4}] // 300

	// 42 + 40 + 300 = 382
	return coroRes + strSum + pairSum
}

func main() {}
