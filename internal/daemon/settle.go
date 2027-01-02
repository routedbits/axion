package daemon

import (
	"context"
	"log/slog"
	"time"
)

// slots is the part of image.Slots that settle needs.
type slots interface {
	Confirmed() (bool, error)
	Confirm() error
}

// settle decides about a system image that was booted for the first time. It
// is kept if the router becomes healthy within the period. The result is why not
// if the system must return to the previous image.
//
// When in doubt it stays: the boot loader returns to the previous image at the
// next boot anyway, while rebooting a system that is fine is an outage, and
// possibly an endless one.
func settle(ctx context.Context, s slots, healthy func(context.Context) error, period time.Duration, log *slog.Logger) error {
	ok, err := s.Confirmed()
	if err != nil {
		log.Error("cannot tell whether the system image is confirmed", "error", err)
		return nil
	}
	if ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, period)
	defer cancel()
	var cause error
	for {
		err := healthy(ctx)
		if err == nil {
			if err = s.Confirm(); err == nil {
				log.Info("new system image confirmed")
				return nil
			}
		}
		if cause == nil || ctx.Err() == nil { // the end of the period is no cause
			cause = err
		}
		select {
		case <-ctx.Done():
			log.Error("new system image does not work", "error", cause)
			return cause
		case <-time.After(min(time.Second, period/10)):
		}
	}
}
