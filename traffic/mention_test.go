package traffic

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// The chat scope check lets a command send a target text that names loopback
// or a metadata service, so the proxy must not contact a host that a header, a
// query, a body or the target's redirect names.
func TestProxyDoesNotContactMentionedHosts(t *testing.T) {
	var mu sync.Mutex
	contacted, asked := 0, 0
	mentioned := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		mu.Lock()
		contacted++
		mu.Unlock()
	}))
	defer mentioned.Close()
	host := strings.TrimPrefix(mentioned.URL, "http://")
	answer := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		asked++
		mu.Unlock()
		w.Header().Set("Location", mentioned.URL+"/")
		w.Header().Set("Refresh", "0; url="+mentioned.URL)
		w.Header().Set("Link", "<"+mentioned.URL+">; rel=preload")
		w.WriteHeader(http.StatusFound)
	})
	plain, secure := httptest.NewServer(answer), httptest.NewTLSServer(answer)
	defer plain.Close()
	defer secure.Close()

	proxyURL, _ := url.Parse("http://" + startProxy(t).Addr())
	transport := &http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return proxyURL, nil }, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // test servers
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport:     transport,
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	for _, target := range []string{plain.URL, secure.URL} {
		for _, method := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"} {
			req, err := http.NewRequest(method, target+"/f?u="+mentioned.URL+"/&next=//"+host, strings.NewReader("u="+mentioned.URL))
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{
				"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Server", "X-Real-Ip", "X-Host", "X-Original-Url", "X-Rewrite-Url", "X-Http-Host-Override",
				"Client-Ip", "True-Client-Ip", "Cf-Connecting-Ip", "Soapaction",
			} {
				req.Header.Set(name, host)
			}
			for _, name := range []string{"Origin", "Referer", "User-Agent", "Cookie", "Authorization", "Content-Type", "Accept", "Accept-Language", "Accept-Encoding", "Cache-Control", "Metadata", "Metadata-Flavor", "Access-Control-Request-Headers"} {
				req.Header.Set(name, mentioned.URL)
			}
			req.Header.Set("Forwarded", "for="+host+";host="+host)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusFound {
				t.Errorf("%s %s: %s", method, target, resp.Status)
			}
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if asked != 14 || contacted != 0 {
		t.Errorf("the target was asked %d times, want 14, and the mentioned host %d times, want 0", asked, contacted)
	}
}
