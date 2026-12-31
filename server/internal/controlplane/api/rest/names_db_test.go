package rest

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// Names and passwords typed into the panel: a bad or taken one gets a 4xx
// that says what is wrong, never a 500 with a database message.
func TestNamesAndPasswordsAreChecked(t *testing.T) {
	s, st, _ := newContractServer(t)
	seed := seedContract(t, st)
	net := "/api/v1/networks/" + seed.network.ID
	long := strings.Repeat("x", 101)
	missing := "00000000-0000-0000-0000-00000000dead"

	for _, c := range []struct {
		name, method, path, body string
		status                   int
		code                     string
	}{
		{"network name taken", "POST", "/api/v1/networks", `{"name":"contract-net"}`, 409, "network_name_taken"},
		{"network name blank", "POST", "/api/v1/networks", `{"name":"   "}`, 400, "invalid_name"},
		{"network name long", "POST", "/api/v1/networks", `{"name":"` + long + `"}`, 400, "invalid_name"},
		{"device name taken", "POST", net + "/servers", `{"name":"contract-node"}`, 409, "node_name_taken"},
		{"device name blank", "POST", net + "/servers", `{"name":"  "}`, 400, "invalid_name"},
		{"device name long", "POST", net + "/servers", `{"name":"` + long + `"}`, 400, "invalid_name"},
		{"device name line break", "POST", net + "/servers", `{"name":"a\nb"}`, 400, "invalid_name"},
		{"device in a missing network", "POST", "/api/v1/networks/" + missing + "/servers", `{"name":"contract-x"}`, 404, "not_found"},
		{"rename to blank", "PUT", "/api/v1/nodes/" + seed.node.ID, `{"name":"   "}`, 400, "invalid_name"},
		{"user name taken", "POST", "/api/v1/users", `{"username":"contract-user","password":"contract-pw-9","role":"viewer"}`, 409, "username_taken"},
		{"password short", "POST", "/api/v1/users", `{"username":"contract-short","password":"123","role":"viewer"}`, 400, "password_too_short"},
		{"password long", "POST", "/api/v1/users", `{"username":"contract-long","password":"` + strings.Repeat("a", 73) + `","role":"viewer"}`, 400, "password_too_long"},
		{"new password short", "PUT", "/api/v1/auth/password", `{"oldPassword":"contract-pw-1","newPassword":"1"}`, 400, "password_too_short"},
		{"devices of a missing network", "GET", "/api/v1/networks/" + missing + "/nodes", "", 404, "not_found"},
		{"devices of a bad id", "GET", "/api/v1/networks/not-a-uuid/nodes", "", 404, "not_found"},
		{"device with a bad id", "GET", "/api/v1/nodes/not-a-uuid", "", 404, "not_found"},
		{"network with a bad id", "GET", "/api/v1/networks/not-a-uuid", "", 404, "not_found"},
	} {
		rec := callAs(t, s, c.method, c.path, c.body, true)
		want := fmt.Sprintf(`"code":"%s"`, c.code)
		if rec.Code != c.status || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%s: %d %s, want %d with %s", c.name, rec.Code, rec.Body.String(), c.status, want)
		}
		if strings.Contains(rec.Body.String(), "pq:") {
			t.Errorf("%s: the answer shows a database message: %s", c.name, rec.Body.String())
		}
	}

	// A second device with the same name in another network is fine, and a
	// rename onto a taken name in the same network is refused.
	other := "/api/v1/networks/" + seed.empty.ID + "/servers"
	if rec := callAs(t, s, "POST", other, `{"name":"contract-node"}`, true); rec.Code != 201 {
		t.Fatalf("same name in another network: %d %s", rec.Code, rec.Body.String())
	}
	if rec := callAs(t, s, "POST", net+"/servers", `{"name":" contract-second "}`, true); rec.Code != 201 ||
		!strings.Contains(rec.Body.String(), `"name":"contract-second"`) {
		t.Fatalf("a name is stored trimmed: %d %s", rec.Code, rec.Body.String())
	}
	nodes, err := st.ListNodes(context.Background(), seed.network.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if n.Name != "contract-second" {
			continue
		}
		rec := callAs(t, s, "PUT", "/api/v1/nodes/"+n.ID, `{"name":"contract-node"}`, true)
		if rec.Code != 409 || !strings.Contains(rec.Body.String(), `"code":"node_name_taken"`) {
			t.Errorf("rename onto a taken name: %d %s", rec.Code, rec.Body.String())
		}
	}
}
