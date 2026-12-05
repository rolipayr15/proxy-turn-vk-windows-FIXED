package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const vkCallTokenURL = "https://api.vk.ru/method/messages.getCallToken?v=5.275"
const vkOKKey = "CGMMEJLGDIHBABABA"

var (
	errVKSessionExpired = errors.New("сессия VK истекла")
	errVKLoginRequired  = errors.New("вход в аккаунт VK не завершён")
)

type vkTurnCredentials struct {
	User string   `json:"u"`
	Pass string   `json:"p"`
	URLs []string `json:"urls"`
}

type vkWebToken struct {
	value     string
	userAgent string
}

type vkAccountSession struct {
	mu          sync.Mutex
	client      *http.Client
	getToken    func(context.Context) (vkWebToken, error)
	token       vkWebToken
	expires     time.Time
	loginFailed bool
	retryAfter  map[string]time.Time
	deviceID    string
}

func (s *vkAccountSession) credentials(ctx context.Context, link string) (vkTurnCredentials, error) {
	for attempt := 0; attempt < 2; attempt++ {
		if s.token.value == "" || time.Now().After(s.expires) {
			token, err := s.getToken(ctx)
			if err != nil {
				return vkTurnCredentials{}, fmt.Errorf("%w: %s", errVKLoginRequired, err)
			}
			s.token, s.expires = token, time.Now().Add(25*time.Minute)
		}
		creds, err := joinVKCall(ctx, s.client, link, s.deviceID, s.token)
		if !errors.Is(err, errVKSessionExpired) {
			return creds, err
		}
		s.token = vkWebToken{}
	}
	return vkTurnCredentials{}, errVKSessionExpired
}

func vkOKEndpoint(base string) string {
	u, err := url.Parse(base)
	if err == nil && u.Scheme == "https" && u.User == nil && u.Port() == "" &&
		(u.Host == "ok.ru" || strings.HasSuffix(u.Host, ".ok.ru") || strings.HasSuffix(u.Host, ".okcdn.ru")) {
		u.RawQuery, u.Fragment, u.RawPath = "", "", ""
		u.Path = strings.TrimRight(u.Path, "/") + "/fb.do"
		return u.String()
	}
	return "https://calls.okcdn.ru/fb.do"
}

// Account call flow adapted from qWDTT v1.4.6 (VkApiJoin.kt), GPL-3.0.
func joinVKCall(ctx context.Context, client *http.Client, link, deviceID string, token vkWebToken) (vkTurnCredentials, error) {
	var creds vkTurnCredentials
	var call struct {
		Error struct {
			Code int `json:"error_code"`
		} `json:"error"`
		Response struct {
			Token string `json:"token"`
			Base  string `json:"api_base_url"`
		} `json:"response"`
	}
	if err := postVKForm(ctx, client, vkCallTokenURL, token.userAgent, url.Values{"access_token": {token.value}}, &call); err != nil {
		return creds, fmt.Errorf("токен звонка VK: %w", err)
	}
	if call.Error.Code == 5 {
		return creds, errVKSessionExpired
	}
	if call.Response.Token == "" {
		return creds, fmt.Errorf("VK не выдал токен звонка (код %d)", call.Error.Code)
	}

	device := sha256.Sum256([]byte("windtt:" + deviceID + ":" + link))
	sessionData, _ := json.Marshal(struct {
		Version       int     `json:"version"`
		DeviceID      string  `json:"device_id"`
		ClientVersion float64 `json:"client_version"`
		ClientType    string  `json:"client_type"`
		Token         string  `json:"auth_token"`
	}{3, fmt.Sprintf("%x-%x-%x-%x-%x", device[:4], device[4:6], device[6:8], device[8:10], device[10:16]), 1.1, "SDK_JS", call.Response.Token})

	endpoint := vkOKEndpoint(call.Response.Base)
	var login struct {
		Session string `json:"session_key"`
	}
	if err := postVKForm(ctx, client, endpoint, token.userAgent, url.Values{
		"method": {"auth.anonymLogin"}, "format": {"JSON"},
		"application_key": {vkOKKey}, "session_data": {string(sessionData)},
	}, &login); err != nil {
		return creds, fmt.Errorf("сессия звонка VK: %w", err)
	}
	if login.Session == "" {
		return creds, errors.New("VK не выдал ключ сессии звонка")
	}

	var join struct {
		Turn struct {
			User       string   `json:"username"`
			Credential string   `json:"credential"`
			Password   string   `json:"password"`
			URLs       []string `json:"urls"`
			URL        string   `json:"url"`
		} `json:"turn_server"`
	}
	if err := postVKForm(ctx, client, endpoint, token.userAgent, url.Values{
		"method": {"vchat.joinConversationByLink"}, "format": {"JSON"},
		"application_key": {vkOKKey}, "session_key": {login.Session},
		"joinLink": {link}, "isVideo": {"false"}, "protocolVersion": {"5"}, "capabilities": {"2F7F"},
	}, &join); err != nil {
		return creds, fmt.Errorf("вход в звонок VK: %w", err)
	}
	creds.User, creds.Pass = join.Turn.User, join.Turn.Credential
	if creds.Pass == "" {
		creds.Pass = join.Turn.Password
	}
	for _, endpoint := range append(join.Turn.URLs, join.Turn.URL) {
		if endpoint = strings.TrimSpace(endpoint); endpoint != "" {
			creds.URLs = append(creds.URLs, endpoint)
		}
	}
	if strings.TrimSpace(creds.User) == "" || strings.TrimSpace(creds.Pass) == "" || len(creds.URLs) == 0 {
		return vkTurnCredentials{}, errors.New("VK не выдал TURN-данные. Проверьте ссылку и доступ к звонку")
	}
	return creds, nil
}

func postVKForm(ctx context.Context, client *http.Client, endpoint, userAgent string, form url.Values, result any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return errors.New("не удалось создать запрос")
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://vk.ru")
	req.Header.Set("Referer", "https://vk.ru/")
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("сбой запроса")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(result); err != nil {
		return errors.New("некорректный ответ API")
	}
	return nil
}

func vkTurnResponse(link string, creds vkTurnCredentials) string {
	payload, _ := json.Marshal(creds)
	return "TURN_CREDS|" + link + "|" + base64.StdEncoding.EncodeToString(payload)
}

func newVKAccountSession(deviceID string) *vkAccountSession {
	return &vkAccountSession{
		client: &http.Client{Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		deviceID: deviceID,
		getToken: openVKAccountWebView,
	}
}

// respond is serialized because the engine uses a single credential reply
// channel. A cancelled login requires an explicit reconnect.
func (s *vkAccountSession) respond(ctx context.Context, link string, send func(string), notify func(string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	if s.loginFailed || link == "" || strings.ContainsAny(link, "|\r\n") || time.Now().Before(s.retryAfter[link]) {
		send("TURN_CREDS|error:account")
		return
	}
	requestCtx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	creds, err := s.credentials(requestCtx, link)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		if errors.Is(err, errVKLoginRequired) || errors.Is(err, errVKSessionExpired) {
			s.loginFailed = true
			notify(err.Error() + ". Переподключитесь для повторного входа.")
		} else {
			if s.retryAfter == nil {
				s.retryAfter = make(map[string]time.Time)
			}
			s.retryAfter[link] = time.Now().Add(20 * time.Second)
			notify(err.Error())
		}
		send("TURN_CREDS|error:account")
		return
	}
	delete(s.retryAfter, link)
	send(vkTurnResponse(link, creds))
}
