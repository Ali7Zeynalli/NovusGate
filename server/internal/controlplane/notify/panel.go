package notify

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// PanelURL is where the web panel answers on its own server.
const PanelURL = "https://127.0.0.1:3007/"

// panelMark is in the panel's page (web/index.html, kept by a web test).
// Another program may have taken the port.
const panelMark = `id="root"`

// panelTimeout bounds one look at the panel.
const panelTimeout = 10 * time.Second

// PanelAnswers asks for the web panel's page like a browser does and says
// why it does not get it.
func PanelAnswers(ctx context.Context, url string) error {
	ctx, cancel := context.WithTimeout(ctx, panelTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "NovusGate")
	client := &http.Client{
		Transport: &http.Transport{
			// The panel's certificate is self-signed. Nothing secret is sent,
			// and the request does not leave the server.
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("it does not answer in time")
	}
	if err != nil {
		return errors.New(withoutURL(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("it answered %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	page, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return errors.New(withoutURL(err))
	}
	if !strings.Contains(string(page), panelMark) {
		return errors.New("another page answers on its port")
	}
	return nil
}
