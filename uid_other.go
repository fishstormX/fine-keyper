//go:build !darwin && !linux && !windows

package main

func peerUID(int) (uint32, error) { return 0, forbidden }
