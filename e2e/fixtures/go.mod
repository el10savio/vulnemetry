module github.com/el10savio/vulnemetry/e2e/fixtures

go 1.25.0

replace github.com/el10savio/vulnemetry => ../..

replace (
	github.com/tidwall/gjson => github.com/tidwall/gjson v1.6.3
	github.com/valyala/fasthttp => github.com/valyala/fasthttp v1.33.0
	golang.org/x/text => golang.org/x/text v0.3.6
	gopkg.in/yaml.v2 => gopkg.in/yaml.v2 v2.2.2
	gopkg.in/yaml.v3 => gopkg.in/yaml.v3 v3.0.0-20210107192922-496545a6307b
)

require (
	github.com/el10savio/vulnemetry v0.0.0-00010101000000-000000000000
	github.com/tidwall/gjson v1.6.3
	github.com/valyala/fasthttp v1.33.0
	golang.org/x/text v0.40.0
	gopkg.in/yaml.v2 v2.2.2
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/andybalholm/brotli v1.2.2 // indirect
	github.com/beorn7/perks v1.0.1 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/google/pprof v0.0.0-20260802141513-ef3492d7dac3 // indirect
	github.com/klauspost/compress v1.19.1 // indirect
	github.com/kr/text v0.2.0 // indirect
	github.com/munnerz/goautoneg v0.0.0-20191010083416-a7dc8b61c822 // indirect
	github.com/prometheus/client_golang v1.24.1 // indirect
	github.com/prometheus/client_model v0.6.2 // indirect
	github.com/prometheus/common v0.70.1 // indirect
	github.com/prometheus/procfs v0.21.1 // indirect
	github.com/tidwall/match v1.0.1 // indirect
	github.com/tidwall/pretty v1.0.2 // indirect
	github.com/valyala/bytebufferpool v1.0.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	google.golang.org/protobuf v1.36.11 // indirect
	gopkg.in/check.v1 v1.0.0-20201130134442-10cb98267c6c // indirect
)
