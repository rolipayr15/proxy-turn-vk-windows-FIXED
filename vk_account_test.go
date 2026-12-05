package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

type vkTestTransport func(*http.Request) (*http.Response, error)

func (f vkTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestVKAccountRefreshAndJoin(t *testing.T) {
	var tokenRequests, callRequests, joinRequests int
	session := vkAccountSession{
		deviceID: "test-installation",
		getToken: func(context.Context) (vkWebToken, error) {
			tokenRequests++
			return vkWebToken{fmt.Sprintf("fixture-%d", tokenRequests), "fixture-agent"}, nil
		},
		client: &http.Client{Transport: vkTestTransport(func(r *http.Request) (*http.Response, error) {
			if r.UserAgent() != "fixture-agent" {
				t.Fatal("VK requests must use the WebView user agent")
			}
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			reply := ""
			switch {
			case r.URL.String() == vkCallTokenURL:
				callRequests++
				switch r.Form.Get("access_token") {
				case "fixture-1":
					reply = `{"error":{"error_code":5,"error_msg":"private data"}}`
				case "fixture-2":
					reply = `{"response":{"token":"call-fixture","api_base_url":"https://calls.okcdn.ru/"}}`
				}
			case r.URL.String() == "https://calls.okcdn.ru/fb.do" && r.Form.Get("method") == "auth.anonymLogin":
				if !strings.Contains(r.Form.Get("session_data"), `"auth_token":"call-fixture"`) {
					t.Fatal("missing call token")
				}
				reply = `{"session_key":"session-fixture"}`
			case r.URL.String() == "https://calls.okcdn.ru/fb.do" && r.Form.Get("method") == "vchat.joinConversationByLink":
				joinRequests++
				if r.Form.Get("session_key") != "session-fixture" || r.Form.Get("joinLink") != "test-link" {
					t.Fatal("missing session or link")
				}
				reply = `{"turn_server":{"username":"turn-user","password":"turn-pass","url":"turn:relay.example:3478"}}`
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(reply))}, nil
		})},
	}
	for i := 0; i < 2; i++ {
		creds, err := session.credentials(context.Background(), "test-link")
		if err != nil || creds.User != "turn-user" || creds.Pass != "turn-pass" || len(creds.URLs) != 1 {
			t.Fatalf("unexpected credential result: %v", err)
		}
	}
	if tokenRequests != 2 || callRequests != 3 || joinRequests != 2 {
		t.Errorf("unexpected request counts: token=%d, call=%d, join=%d", tokenRequests, callRequests, joinRequests)
	}
}

func TestVKAccountRejectsUntrustedOKHost(t *testing.T) {
	for _, raw := range []string{"http://calls.okcdn.ru", "https://calls.okcdn.ru.example", "https://user@other.ok.ru", "https://other.ok.ru:9999"} {
		if got := vkOKEndpoint(raw); got != "https://calls.okcdn.ru/fb.do" {
			t.Errorf("unsafe endpoint accepted for %q: %q", raw, got)
		}
	}
}

func TestVKAccountCancelledLoginDoesNotPromptAgain(t *testing.T) {
	var windows, warnings int
	session := vkAccountSession{getToken: func(context.Context) (vkWebToken, error) {
		windows++
		return vkWebToken{}, fmt.Errorf("login cancelled")
	}}
	for i := 0; i < 2; i++ {
		session.respond(context.Background(), "fixture", func(line string) {
			if line != "TURN_CREDS|error:account" {
				t.Errorf("unexpected response: %q", line)
			}
		}, func(string) { warnings++ })
	}
	if windows != 1 || warnings != 1 {
		t.Errorf("prompts=%d warnings=%d, want one each", windows, warnings)
	}
}

func TestVKAccountAPIFailureKeepsOtherLinksAvailable(t *testing.T) {
	var tokenRequests, callRequests int
	session := vkAccountSession{
		getToken: func(context.Context) (vkWebToken, error) {
			tokenRequests++
			return vkWebToken{"fixture", "fixture-agent"}, nil
		},
		client: &http.Client{Transport: vkTestTransport(func(r *http.Request) (*http.Response, error) {
			callRequests++
			return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader("sensitive raw response"))}, nil
		})},
	}
	for _, link := range []string{"link-a", "link-a", "link-b"} {
		session.respond(context.Background(), link, func(line string) {
			if line != "TURN_CREDS|error:account" {
				t.Errorf("unexpected response: %q", line)
			}
		}, func(message string) {
			if !strings.HasSuffix(message, "HTTP 503") {
				t.Errorf("unexpected warning: %q", message)
			}
		})
	}
	if tokenRequests != 1 || callRequests != 2 {
		t.Errorf("token=%d calls=%d, want one token and two calls", tokenRequests, callRequests)
	}
}
