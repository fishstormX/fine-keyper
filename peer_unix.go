//go:build !windows

package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

func listenPeer(path string) (net.Listener, error) {
	dir, err := os.Stat(filepath.Dir(path))
	if !filepath.IsAbs(path) || err != nil || !dir.IsDir() || dir.Mode().Perm()&0022 != 0 {
		return nil, errors.New("use an absolute socket path inside a directory writable only by its owner")
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	// Only the socket itself is shared. The vault directory remains private.
	if err = os.Chmod(path, 0666); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}
func connectPeer(path string) (net.Conn, error) { return net.DialTimeout("unix", path, 3*time.Second) }
func peerID(c net.Conn) (string, error) {
	raw, err := c.(*net.UnixConn).SyscallConn()
	if err != nil {
		return "", err
	}
	var uid uint32
	var e error
	err = raw.Control(func(fd uintptr) { uid, e = peerUID(int(fd)) })
	if err != nil {
		return "", err
	}
	return strconv.FormatUint(uint64(uid), 10), e
}
