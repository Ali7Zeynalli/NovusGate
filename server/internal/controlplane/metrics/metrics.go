// Package metrics holds the server's numbers in a form every monitoring
// module can pass on, and writes them the way Prometheus reads them.
package metrics

import (
	"bufio"
	"io"
	"strconv"
	"strings"
)

// Type is how a number behaves: a gauge goes up and down, a counter only
// grows (and starts again at 0).
type Type string

const (
	Gauge   Type = "gauge"
	Counter Type = "counter"
)

// Label is one name and value that tells samples of a family apart.
type Label struct{ Name, Value string }

// Sample is one number.
type Sample struct {
	Labels []Label
	Value  float64
}

// Family is one metric with its samples.
type Family struct {
	Name, Help string
	Type       Type
	Samples    []Sample
}

// Add appends a sample; labels are name, value pairs.
func (f *Family) Add(value float64, labels ...string) {
	s := Sample{Value: value}
	for i := 0; i+1 < len(labels); i += 2 {
		s.Labels = append(s.Labels, Label{labels[i], labels[i+1]})
	}
	f.Samples = append(f.Samples, s)
}

// Bool is 1 for true and 0 for false.
func Bool(v bool) float64 {
	if v {
		return 1
	}
	return 0
}

// ContentType of WriteText.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

var (
	helpEscaper  = strings.NewReplacer(`\`, `\\`, "\n", `\n`)
	valueEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)
)

// WriteText writes the families in the Prometheus text format. A family
// without samples is left out.
func WriteText(w io.Writer, families []Family) error {
	b := bufio.NewWriter(w)
	for _, f := range families {
		if len(f.Samples) == 0 {
			continue
		}
		b.WriteString("# HELP " + f.Name + " " + helpEscaper.Replace(f.Help) + "\n# TYPE " + f.Name + " " + string(f.Type) + "\n")
		for _, s := range f.Samples {
			b.WriteString(f.Name)
			for i, l := range s.Labels {
				b.WriteByte("{,"[min(i, 1)])
				b.WriteString(l.Name + `="` + valueEscaper.Replace(strings.ToValidUTF8(l.Value, "\uFFFD")) + `"`)
			}
			if len(s.Labels) > 0 {
				b.WriteByte('}')
			}
			b.WriteString(" " + strconv.FormatFloat(s.Value, 'f', -1, 64) + "\n")
		}
	}
	return b.Flush()
}

// InterfaceBytes reads /proc/net/dev: received and sent bytes by interface.
func InterfaceBytes(procNetDev string) map[string][2]uint64 {
	out := map[string][2]uint64{}
	for _, line := range strings.Split(procNetDev, "\n") {
		name, rest, ok := strings.Cut(line, ":")
		f := strings.Fields(rest)
		if !ok || len(f) < 9 {
			continue
		}
		rx, err1 := strconv.ParseUint(f[0], 10, 64)
		tx, err2 := strconv.ParseUint(f[8], 10, 64)
		if err1 == nil && err2 == nil {
			out[strings.TrimSpace(name)] = [2]uint64{rx, tx}
		}
	}
	return out
}
