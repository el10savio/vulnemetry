package wire

import "time"

type Snapshot struct {
	Service      string
	Replica      string
	GOOS         string
	GOARCH       string
	WindowMs     uint32
	BootID       string
	CPUAvailable bool
	Frames       []FrameCount
}

type FrameCount struct {
	Symbol   string
	Package  string
	Module   string
	Version  string
	Observer string
	Windows  uint64
	Samples  uint64
	LastSeen time.Time
}
