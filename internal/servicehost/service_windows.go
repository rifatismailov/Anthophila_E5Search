package servicehost

import (
	"context"
	"errors"
	"time"

	"golang.org/x/sys/windows/svc"
)

func Run(name string, worker func(context.Context) error) error {
	isService, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if !isService {
		return worker(context.Background())
	}
	return svc.Run(name, serviceHandler{worker: worker})
}

type serviceHandler struct {
	worker func(context.Context) error
}

func (h serviceHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.worker(ctx) }()
	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err != nil {
				return false, 1
			}
			return false, 0
		case change := <-requests:
			switch change.Cmd {
			case svc.Interrogate:
				changes <- change.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case err := <-done:
					if err != nil && !errors.Is(err, context.Canceled) {
						return false, 1
					}
				case <-time.After(30 * time.Second):
					return false, 1
				}
				return false, 0
			default:
				changes <- change.CurrentStatus
			}
		}
	}
}
