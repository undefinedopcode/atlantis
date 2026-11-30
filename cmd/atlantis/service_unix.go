//go:build !windows

package main

import "os"

// asService: only Windows has a service manager to talk to.
func asService(string, chan<- os.Signal) (finish func()) { return func() {} }
