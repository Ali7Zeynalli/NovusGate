package metrics

import (
	"reflect"
	"strings"
	"testing"
)

func TestWriteText(t *testing.T) {
	up := Family{Name: "x_up", Help: "Runs \\ or\nnot", Type: Gauge}
	up.Add(Bool(true), "network", "Office \"A\"\\B\nC", "interface", "wg0")
	up.Add(Bool(false), "network", "bad \xff byte", "interface", "wg1")
	bytes := Family{Name: "x_bytes_total", Help: "Bytes", Type: Counter}
	bytes.Add(1234567890123)
	var b strings.Builder
	if err := WriteText(&b, []Family{up, {Name: "x_empty", Help: "nothing", Type: Gauge}, bytes}); err != nil {
		t.Fatal(err)
	}
	want := `# HELP x_up Runs \\ or\nnot
# TYPE x_up gauge
x_up{network="Office \"A\"\\B\nC",interface="wg0"} 1
x_up{network="bad ` + "\uFFFD" + ` byte",interface="wg1"} 0
# HELP x_bytes_total Bytes
# TYPE x_bytes_total counter
x_bytes_total 1234567890123
`
	if b.String() != want {
		t.Errorf("got\n%s\nwant\n%s", b.String(), want)
	}
}

func TestInterfaceBytes(t *testing.T) {
	got := InterfaceBytes("Inter-|   Receive                                                |  Transmit\n" +
		" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
		"    lo:  100    2 0 0 0 0 0 0  100    2 0 0 0 0 0 0\n" +
		"   wg0: 18446744073709551615 7 0 0 0 0 0 0 5000 9 0 0 0 0 0 0\n" +
		"  half: 1 2\n")
	want := map[string][2]uint64{"lo": {100, 100}, "wg0": {18446744073709551615, 5000}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
}
