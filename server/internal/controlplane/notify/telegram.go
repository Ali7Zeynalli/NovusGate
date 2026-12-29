package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// Telegram sends through the Bot API.
type Telegram struct {
	BaseURL string // https://api.telegram.org
	Client  *http.Client
}

// Send posts the text to the chat. Errors carry Telegram's description but
// never the token (it is part of the URL, which net/http errors would
// include).
func (t *Telegram) Send(ctx context.Context, to Target, m Message) error {
	body, _ := json.Marshal(map[string]any{"chat_id": to.ChatID, "text": m.Text, "disable_web_page_preview": true})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.BaseURL+"/bot"+to.Secrets.BotToken+"/sendMessage", bytes.NewReader(body))
	if err != nil {
		return errors.New("telegram: invalid request")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := t.Client.Do(req)
	if err != nil {
		return fmt.Errorf("telegram unreachable: %s", WithoutURL(err))
	}
	defer resp.Body.Close()
	var out struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	_ = json.Unmarshal(raw, &out)
	if resp.StatusCode != http.StatusOK || !out.OK {
		if out.Description == "" {
			out.Description = resp.Status
		}
		return fmt.Errorf("telegram: %s", out.Description)
	}
	return nil
}

// WithoutURL is the reason of an HTTP client error without the URL, which
// holds a secret for both Telegram and webhooks.
func WithoutURL(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err.Error()
	}
	return "request failed"
}
