package wireguard

import "regexp"

var (
	// wg repeats the part of wgN.conf it does not accept: a private key with
	// one wrong character, or a whole line. The name of a setting may stay.
	quotedKey  = regexp.MustCompile("(Key is not the correct length or format: `)[^\\n]*'")
	quotedLine = regexp.MustCompile("(Line unrecognized: `(?:[A-Za-z]{1,20}=)?)[^\\n]*'")
	keyLike    = regexp.MustCompile(`[A-Za-z0-9+/]{40,}=*`)
)

// HideKeys takes keys out of what wg, wg-quick and their journal say, so
// that the text can go to the log, the panel and the notifications.
func HideKeys(text string) string {
	text = quotedKey.ReplaceAllString(text, "${1}[key]'")
	text = quotedLine.ReplaceAllString(text, "${1}[hidden]'")
	return keyLike.ReplaceAllString(text, "[key]")
}
