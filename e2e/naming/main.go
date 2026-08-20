package main

import (
	"flag"
	"fmt"
	"time"
)

func main() {
	dur := flag.Duration("duration", 5*time.Second, "how long to exercise the call sites")
	flag.Parse()

	sites := Sites()
	fmt.Printf("exercising %d call sites for %s\n", len(sites), *dur)
	for _, s := range sites {
		fmt.Printf("  %-42s %s\n    -> %s\n", s.Name, s.Shape, s.Symbol)
	}

	deadline := time.Now().Add(*dur)
	for time.Now().Before(deadline) {
		for _, s := range sites {
			s.Call()
		}
	}
	fmt.Println("done")
}
