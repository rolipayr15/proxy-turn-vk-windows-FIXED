//go:build !windows

package main

import (
	"context"
	"errors"
)

const vkAccountSupported = false

func openVKAccountWebView(context.Context) (vkWebToken, error) {
	return vkWebToken{}, errors.New("вход в аккаунт VK доступен в Windows")
}
