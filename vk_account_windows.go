//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"golang.org/x/sys/windows"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	webview2 "github.com/jchv/go-webview2"
)

const vkAccountSupported = true

var vkAccountWindow sync.Mutex

// The first-party WebView session sends its own cookies, including HttpOnly
// cookies. Native code receives only the short-lived web token.
const vkWebTokenScript = `(() => {
	if (window.top !== window) return;
	const domain = {"https://vk.ru":"vk.ru","https://vk.com":"vk.com"}[location.origin];
	if (!domain) return;
	const check = async () => {
		try {
			const response = await fetch("https://login." + domain + "/?act=web_token", {
				method: "POST",
				credentials: "include",
				redirect: "error",
				body: new URLSearchParams({version:"1", app_id:"6287487", access_token:""})
			});
			if (!response.ok) return;
			const result = await response.json();
			const token = result?.data?.access_token;
			if (typeof token === "string" && token) window.wdttVKToken("__NONCE__", token, navigator.userAgent);
		} catch (_) {}
	};
	check();
	const timer = setInterval(check, 5000);
	window.addEventListener("pagehide", () => clearInterval(timer), {once:true});
})();`

func openVKAccountWebView(ctx context.Context) (vkWebToken, error) {
	vkAccountWindow.Lock()
	defer vkAccountWindow.Unlock()
	if err := ctx.Err(); err != nil {
		return vkWebToken{}, errors.New("истекло время ожидания входа в VK")
	}
	localAppData, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		return vkWebToken{}, errors.New("каталог профиля Windows недоступен")
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	var nonceBytes [32]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return vkWebToken{}, errors.New("не удалось открыть безопасную сессию VK")
	}
	nonce := hex.EncodeToString(nonceBytes[:])
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		AutoFocus: true,
		DataPath:  filepath.Join(localAppData, "WinDTT", "webview2_vk_account"),
		WindowOptions: webview2.WindowOptions{
			Title: "WinDTT — вход в аккаунт VK", Width: 550, Height: 730, Center: true,
		},
	})
	if w == nil {
		return vkWebToken{}, errors.New("для входа в VK требуется Microsoft Edge WebView2 Runtime")
	}
	var token vkWebToken
	if err := w.Bind("wdttVKToken", func(proof, value, userAgent string) {
		if proof == nonce && token.value == "" && len(value) > 0 && len(value) < 8192 &&
			len(userAgent) > 0 && len(userAgent) < 1024 && !strings.ContainsAny(userAgent, "\r\n") {
			token = vkWebToken{value, userAgent}
			w.Destroy()
		}
	}); err != nil {
		w.Destroy()
		return vkWebToken{}, errors.New("не удалось запустить окно входа VK")
	}
	w.Init(strings.Replace(vkWebTokenScript, "__NONCE__", nonce, 1))
	w.Navigate("https://vk.ru/feed")

	closed := make(chan struct{})
	defer close(closed)
	go func() {
		select {
		case <-ctx.Done():
			w.Dispatch(func() { w.Destroy() })
		case <-closed:
		}
	}()
	w.Run()
	if ctx.Err() != nil {
		return vkWebToken{}, errors.New("истекло время ожидания входа в VK")
	}
	if token.value == "" {
		return vkWebToken{}, errors.New("вход в VK отменён")
	}
	return token, nil
}
