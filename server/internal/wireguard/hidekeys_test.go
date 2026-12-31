package wireguard

import (
	"strings"
	"testing"
)

// What the wg of Ubuntu 24.04 prints for a wgN.conf with a mistake in or around its
// key (made for this test, used nowhere).
func TestHideKeys(t *testing.T) {
	const key = "SFEZTQpEFf//S/qIS7qXYLd45g8rKqqrBd6anuLY+3o="
	const badKey, badLine = "Key is not the correct length or format: `", "Line unrecognized: `"
	for name, c := range map[string]struct{ in, want string }{
		"extra character":   {badKey + key + "A'", badKey + "[key]'"},
		"cut":               {badKey + key[:39] + "'", badKey + "[key]'"},
		"cut short":         {badKey + key[:25] + "'", badKey + "[key]'"},
		"foreign character": {badKey + key[:20] + "-" + key[21:] + "'", badKey + "[key]'"},
		"quote inside":      {badKey + key[:20] + "'" + key[21:] + "'", badKey + "[key]'"},
		"misspelled name":   {badLine + "PrivatKey=" + key + "'", badLine + "PrivatKey=[hidden]'"},
		"no name":           {badLine + key + "'", badLine + "[hidden]'"},
		"elsewhere":         {"wg set wg1 private-key " + key, "wg set wg1 private-key [key]"},
		"nothing to hide":   {"RTNETLINK answers: Address already in use", "RTNETLINK answers: Address already in use"},
	} {
		in := "[#] wg setconf wg1 /dev/fd/63\n" + c.in + "\nConfiguration parsing error\nFailed with result 'exit-code'."
		want := "[#] wg setconf wg1 /dev/fd/63\n" + c.want + "\nConfiguration parsing error\nFailed with result 'exit-code'."
		got := HideKeys(in)
		if got != want {
			t.Errorf("%s: got %q\nwant %q", name, got, want)
		}
		if again := HideKeys(got); again != got {
			t.Errorf("%s: hiding twice changes it: %q", name, again)
		}
	}
}

// The reason goes to the log and the panel as it is.
func TestFailedUnitDoesNotTellItsKey(t *testing.T) {
	h := fakeHost(t, false, false)
	h.fail[isActive] = true
	h.fail["systemctl start wg-quick@wg3"] = true
	h.out["journalctl -u wg-quick@wg3 -n 10 --no-pager -o cat"] = "Key is not the correct length or format: `SFEZTQpEFf//S/qIS7qX-Ld45g8rKqqrBd6anuLY+3o='"
	err := NewManager("wg3").Up()
	if err == nil || !strings.Contains(err.Error(), "correct length or format: `[key]'") || strings.Contains(err.Error(), "SFEZ") {
		t.Fatalf("err = %v", err)
	}
}
