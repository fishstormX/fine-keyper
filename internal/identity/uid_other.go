//go:build !darwin && !linux && !windows

package identity

func peerUID(int) (uint32, error) { return 0, ErrForbidden }
