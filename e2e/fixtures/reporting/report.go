package main

import (
	"github.com/tidwall/gjson"
)

type Summary struct {
	Region      string  `json:"region"`
	Instances   int     `json:"instances"`
	Healthy     int     `json:"healthy"`
	P95Latency  float64 `json:"p95LatencyMs"`
	TotalOrders int64   `json:"totalOrders"`
}

type Reporter struct{}

func (Reporter) Build(payload string) Summary {
	instances := gjson.Get(payload, "instances")

	var healthy int
	var latencies []float64
	instances.ForEach(func(_, inst gjson.Result) bool {
		if inst.Get("healthy").Bool() {
			healthy++
		}
		latencies = append(latencies, inst.Get("latency_ms").Float())
		return true
	})

	return Summary{
		Region:      gjson.Get(payload, "meta.region").String(),
		Instances:   int(instances.Get("#").Int()),
		Healthy:     healthy,
		P95Latency:  p95(latencies),
		TotalOrders: gjson.Get(payload, "totals.orders").Int(),
	}
}

func p95(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	max := v[0]
	for _, x := range v {
		if x > max {
			max = x
		}
	}
	return max
}
