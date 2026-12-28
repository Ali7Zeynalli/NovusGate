package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPanelAnswers(t *testing.T) {
	status, body := 200, `<html><body><div id="root"></div></body></html>`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status == 302 {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	defer srv.Close()
	check := func(want string) {
		t.Helper()
		err := PanelAnswers(context.Background(), srv.URL+"/")
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Fatalf("err = %v, want %q", err, want)
		}
	}
	check("") // its certificate is self-signed
	status = 500
	check("it answered 500 Internal Server Error")
	status = 302
	check("it answered 302")
	status, body = 200, "<html>something else</html>"
	check("another page")
	hang := make(chan struct{})
	slow := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-hang }))
	defer slow.Close()
	defer close(hang)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := PanelAnswers(ctx, slow.URL); err == nil || !strings.Contains(err.Error(), "in time") {
		t.Fatalf("hanging panel: %v", err)
	}
	srv.Close()
	check("connection refused")
}
