//go:build !windows

package main

func vpnHasAdministrator() bool { return false }
