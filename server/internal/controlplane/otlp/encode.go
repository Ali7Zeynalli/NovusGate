// Package otlp sends the server's numbers to a monitoring system that speaks
// OpenTelemetry (OTLP over HTTP, binary protobuf).
//
// The message is small and its field numbers never change, so it is written
// here by hand; the OpenTelemetry SDK would bring its own collecting,
// batching and some twenty packages for the same bytes.
package otlp

import (
	"encoding/binary"
	"math"
	"strings"
	"time"

	"github.com/novusgate/novusgate/internal/controlplane/metrics"
)

// Resource says whose numbers they are. Prometheus and Grafana turn the
// service name into the label "job" and the instance into "instance".
type Resource struct {
	Instance string // the server's name
	Version  string // of NovusGate
}

// ServiceName is the same as job_name in the text for prometheus.yml, so one
// dashboard fits both ways.
const ServiceName = "novusgate"

// protobuf wire types
const (
	varint  = 0
	fixed64 = 1
	lengthd = 2
)

func tag(b []byte, field, wire int) []byte {
	return binary.AppendUvarint(b, uint64(field)<<3|uint64(wire))
}

func appendBytes(b []byte, field int, v []byte) []byte {
	b = binary.AppendUvarint(tag(b, field, lengthd), uint64(len(v)))
	return append(b, v...)
}

// appendString: a protobuf string must be valid UTF-8, or the whole message
// is refused.
func appendString(b []byte, field int, v string) []byte {
	return appendBytes(b, field, []byte(strings.ToValidUTF8(v, "\uFFFD")))
}

func appendFixed64(b []byte, field int, v uint64) []byte {
	return binary.LittleEndian.AppendUint64(tag(b, field, fixed64), v)
}

// keyValue is common.v1.KeyValue with a string value.
func keyValue(key, value string) []byte {
	return appendBytes(appendString(nil, 1, key), 2, appendString(nil, 1, value))
}

// Encode writes the families as an ExportMetricsServiceRequest, all measured
// at the time at. Counters are cumulative; when they started is not known
// (an interface or Fail2Ban may have restarted), so no start time is given.
func Encode(res Resource, families []metrics.Family, at time.Time) []byte {
	var resource []byte
	for _, kv := range [][2]string{{"service.name", ServiceName}, {"service.instance.id", res.Instance},
		{"host.name", res.Instance}, {"service.version", res.Version}} {
		if kv[1] != "" {
			resource = appendBytes(resource, 1, keyValue(kv[0], kv[1]))
		}
	}
	scope := appendBytes(nil, 1, appendString(nil, 1, ServiceName))
	for _, f := range families {
		if len(f.Samples) == 0 {
			continue
		}
		var data []byte
		for _, s := range f.Samples {
			point := appendFixed64(nil, 3, uint64(at.UnixNano()))
			point = appendFixed64(point, 4, math.Float64bits(s.Value))
			for _, l := range s.Labels {
				point = appendBytes(point, 7, keyValue(l.Name, l.Value))
			}
			data = appendBytes(data, 1, point)
		}
		// No unit: Prometheus would add it to the name.
		m := appendString(appendString(nil, 1, f.Name), 2, f.Help)
		if f.Type == metrics.Counter {
			data = binary.AppendUvarint(tag(data, 2, varint), 2) // cumulative
			data = binary.AppendUvarint(tag(data, 3, varint), 1) // only grows
			m = appendBytes(m, 7, data)
		} else {
			m = appendBytes(m, 5, data)
		}
		scope = appendBytes(scope, 2, m)
	}
	return appendBytes(nil, 1, appendBytes(appendBytes(nil, 1, resource), 2, scope))
}

// fields reads the top level of a protobuf message: the last number and the
// last bytes of each field. Anything it cannot read ends it.
func fields(b []byte) (numbers map[int]uint64, texts map[int][]byte) {
	numbers, texts = map[int]uint64{}, map[int][]byte{}
	for len(b) > 0 {
		key, n := binary.Uvarint(b)
		if n <= 0 {
			return
		}
		b = b[n:]
		field := int(key >> 3)
		switch key & 7 {
		case varint:
			v, n := binary.Uvarint(b)
			if n <= 0 {
				return
			}
			numbers[field], b = v, b[n:]
		case lengthd:
			l, n := binary.Uvarint(b)
			if n <= 0 || l > uint64(len(b)-n) {
				return
			}
			texts[field], b = b[n:n+int(l)], b[n+int(l):]
		default:
			return
		}
	}
	return
}
