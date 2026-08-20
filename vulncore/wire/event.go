package wire

import "time"

type Frame struct {
	Symbol  string
	Package string
	Module  string
	Version string
}

const StdlibModule = "stdlib"

const (
	ObserverCPU       = "cpu"
	ObserverGoroutine = "goroutine"
)

type ExecEvent struct {
	Timestamp time.Time
	Service   string
	Symbol    string
	Package   string
	Module    string
	Version   string
	Samples   uint32
	WindowMs  uint32
	GOOS      string
	GOARCH    string

	Observer string
}

const (
	MatchSymbol  = "symbol"
	MatchPackage = "package"
)

type Hit struct {
	Timestamp time.Time
	Service   string
	OSVID     string
	Symbol    string
	Package   string
	Module    string
	Version   string
	Severity  string
	MatchKind string
	Samples   uint32

	Observer string
}
