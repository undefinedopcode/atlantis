//go:build !linux && !darwin && !windows

package main

import "errors"

var errNoInstall = errors.New("server install isn't supported on this platform yet; atlantis server start runs a server until the machine restarts")

func installServer(*installer, string, installRecord) (object, error) { return nil, errNoInstall }

func uninstallServer(*installer) (object, error) { return nil, errNoInstall }
