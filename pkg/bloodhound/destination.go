package bloodhound

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/url"
	"strings"
)

// DestinationID identifies the API origin and base path without storing its URL in receipts.
func (c *Client) DestinationID() string {
	if c == nil {
		return ""
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return ""
	}
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if port != "" && !(u.Scheme == "https" && port == "443" || u.Scheme == "http" && port == "80") {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	digest := sha256.Sum256([]byte(u.Scheme + "://" + host + strings.TrimRight(u.EscapedPath(), "/")))
	return hex.EncodeToString(digest[:])
}
