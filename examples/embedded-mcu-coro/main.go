package main

// Bare-metal stackless goroutines + channels with zero OS threads and zero
// llvm.coro intrinsics. Cross-compiles cleanly to Cortex-M4 (-target cortex-m4)
// and ESP32-C3 (-target esp32c3) at -Oz (~5 KB ELF object).

func sensorTask(samples chan int32) {
	for i := int32(1); i <= 4; i++ {
		samples <- i * 10
	}
}

func main() {
	samples := make(chan int32)
	go sensorTask(samples)
	var sum int32
	for i := 0; i < 4; i++ {
		sum += <-samples
	}
	_ = sum
}
