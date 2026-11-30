//go:build windows

package main

import (
	"log"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows/svc"
)

// asService: when Windows' service manager started this server (server
// install's service), it's told the server runs, and asked to stop it
// through sig; the log goes to the state directory's server.log (a
// service has no console). finish, when the server has shut down, tells
// the service manager it stopped. Otherwise both do nothing.
func asService(stateDir string, sig chan<- os.Signal) (finish func()) {
	if in, err := svc.IsWindowsService(); err != nil || !in {
		return func() {}
	}
	if stateDir != "" && os.MkdirAll(stateDir, 0o700) == nil {
		path := filepath.Join(stateDir, "server.log")
		if fi, err := os.Stat(path); err == nil && fi.Size() > 50<<20 {
			os.Rename(path, path+".1")
		}
		if f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			log.SetOutput(f)
			os.Stderr = f
		}
	}
	h := &serviceHandler{sig: sig, done: make(chan struct{})}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		if err := svc.Run(serviceName(), h); err != nil {
			log.Printf("service: %v", err)
		}
	}()
	return func() {
		close(h.done)
		<-stopped
	}
}

type serviceHandler struct {
	sig  chan<- os.Signal
	done chan struct{}
}

func (h *serviceHandler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepts = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.Running, Accepts: accepts}
	for {
		select {
		case r := <-req:
			switch r.Cmd {
			case svc.Interrogate:
				status <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				log.Printf("service: asked to stop")
				status <- svc.Status{State: svc.StopPending}
				select {
				case h.sig <- syscall.SIGTERM:
				default:
				}
			}
		case <-h.done:
			status <- svc.Status{State: svc.StopPending}
			return false, 0
		}
	}
}
