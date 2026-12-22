package main

import (
	"context"
	"net"
	"runtime"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

func listenPeer(name string) (net.Listener, error) {
	if !validName.MatchString(name) {
		return nil, invalid
	}
	return winio.ListenPipe(`\\.\pipe\fine-keyper-`+name, &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;GA;;;OW)(A;;0x12019b;;;AU)"})
}
func connectPeer(name string) (net.Conn, error) {
	if !validName.MatchString(name) {
		return nil, invalid
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return winio.DialPipeAccessImpLevel(ctx, `\\.\pipe\fine-keyper-`+name, 0x12019b, winio.PipeImpLevelIdentification)
}

var identifyPipe = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")

func peerID(c net.Conn) (string, error) {
	f, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return "", forbidden
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if success, _, err := identifyPipe.Call(f.Fd()); success == 0 {
		return "", err
	}
	var token windows.Token
	err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &token)
	if windows.RevertToSelf() != nil {
		panic("could not restore service identity")
	}
	if err != nil {
		return "", err
	}
	defer token.Close()
	u, err := token.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}
