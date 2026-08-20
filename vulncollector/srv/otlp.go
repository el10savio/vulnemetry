package srv

import (
	"bytes"
	"fmt"
	"math"
	"strconv"

	"github.com/el10savio/vulnemetry/vulncore"
)

type exportRequest struct {
	ResourceMetrics []resourceMetrics `json:"resourceMetrics"`
}

type resourceMetrics struct {
	Resource     resource       `json:"resource"`
	ScopeMetrics []scopeMetrics `json:"scopeMetrics"`
}

type resource struct {
	Attributes []attribute `json:"attributes"`
}

type scopeMetrics struct {
	Metrics []metric `json:"metrics"`
}

type metric struct {
	Name  string  `json:"name"`
	Gauge *points `json:"gauge"`
	Sum   *points `json:"sum"`
}

type points struct {
	DataPoints []dataPoint `json:"dataPoints"`
}

type dataPoint struct {
	Attributes   []attribute `json:"attributes"`
	TimeUnixNano jsonInt64   `json:"timeUnixNano"`
	AsDouble     *jsonFloat  `json:"asDouble"`
	AsInt        *jsonInt64  `json:"asInt"`
}

type attribute struct {
	Key   string   `json:"key"`
	Value anyValue `json:"value"`
}

type anyValue struct {
	StringValue *string    `json:"stringValue"`
	IntValue    *jsonInt64 `json:"intValue"`
	DoubleValue *jsonFloat `json:"doubleValue"`
	BoolValue   *bool      `json:"boolValue"`
}

func (m *metric) samples() []dataPoint {
	switch {
	case m.Sum != nil:
		return m.Sum.DataPoints
	case m.Gauge != nil:
		return m.Gauge.DataPoints
	}

	return nil
}

func (p *dataPoint) value() float64 {
	switch {
	case p.AsInt != nil:
		return float64(*p.AsInt)
	case p.AsDouble != nil:
		return float64(*p.AsDouble)
	}

	return 0
}

type jsonInt64 int64

func (n *jsonInt64) UnmarshalJSON(b []byte) error {
	s := string(bytes.Trim(b, `"`))
	if s == "" || s == "null" {
		return nil
	}

	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return fmt.Errorf("otlp int64 %q: %w", s, err)
	}
	*n = jsonInt64(v)

	return nil
}

type jsonFloat float64

func (f *jsonFloat) UnmarshalJSON(b []byte) error {
	switch s := string(bytes.Trim(b, `"`)); s {
	case "", "null":
	case "NaN":
		*f = jsonFloat(math.NaN())
	case "Infinity":
		*f = jsonFloat(math.Inf(1))
	case "-Infinity":
		*f = jsonFloat(math.Inf(-1))
	default:
		v, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return fmt.Errorf("otlp double %q: %w", s, err)
		}
		*f = jsonFloat(v)
	}

	return nil
}

type otlpLabels struct {
	point []attribute
}

func (l otlpLabels) Get(name string) string {
	v, _ := lookup(l.point, name)

	return v
}

func lookup(attrs []attribute, key string) (string, bool) {
	for i := range attrs {
		if attrs[i].Key == key {
			return attrs[i].Value.text(), true
		}
	}

	return "", false
}

func (v anyValue) text() string {
	switch {
	case v.StringValue != nil:
		return *v.StringValue
	case v.IntValue != nil:
		return strconv.FormatInt(int64(*v.IntValue), 10)
	case v.BoolValue != nil:
		return strconv.FormatBool(*v.BoolValue)
	case v.DoubleValue != nil:
		return strconv.FormatFloat(float64(*v.DoubleValue), 'g', -1, 64)
	}

	return ""
}

var _ vulncore.Labels = otlpLabels{}
