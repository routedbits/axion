package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/image"
)

// trialMachine is the part of platform.Machine that decides about new software.
type trialMachine interface {
	slots
	Slots() ([]image.Slot, error)
	// GaveUp remembers for the previous version why this one was not kept.
	GaveUp(reason string) error
	Reboot() error
}

// unreadable is a reason not to keep new software, for users.
const unreadable = "it cannot use the saved configuration"

// leave decides, before anything is applied, about new software that cannot use the saved
// configuration, such as after a statement was renamed. With an older configuration or none, users
// may have no access, and old policies would be active. So the machine returns to the previous
// version at once. The result is true if it restarts.
//
// It stays if it has proved itself before, or if there is no way back: then, an older
// configuration is better than no router. cmdline returns parameters of the kernel: see
// grub-disk.cfg. axion.chosen is set if somebody has selected the slot in the boot menu, or the
// boot loader because the other one failed.
func leave(m trialMachine, cmdline func(name string) string, usable func() error, log *slog.Logger) bool {
	if confirmed, err := m.Confirmed(); confirmed || err != nil || cmdline("axion.chosen") != "" || cmdline("axion.recovery") != "" {
		return false // settle reports the error
	}
	problem := usable()
	if problem == nil {
		return false
	}
	return giveUp(m, unreadable+": "+first(problem), log)
}

// first returns the first of several errors, in one line.
func first(err error) string {
	head, rest, _ := strings.Cut(err.Error(), "\n")
	if strings.HasSuffix(head, ":") { // a heading
		next, _, _ := strings.Cut(rest, "\n")
		head += " " + next
	}
	return head
}

// prove keeps new software if it becomes healthy within the period. Otherwise the machine
// restarts with the previous version, and the result is false. If it cannot, there is no time limit.
func prove(ctx context.Context, m trialMachine, healthy func(context.Context) error, period time.Duration, log *slog.Logger) bool {
	problem := settle(ctx, m, healthy, period, log)
	if problem == nil {
		return true
	}
	if ctx.Err() != nil {
		return true // the daemon ends before the period does, which says nothing about the software
	}
	if giveUp(m, fmt.Sprintf("it did not work after %.0f minutes: %s", period.Minutes(), first(problem)), log) {
		return false
	}
	// It has to do. Once it works it is kept, or nobody could upgrade it.
	_ = settle(ctx, m, healthy, math.MaxInt64, log)
	return true
}

// giveUp returns to the previous version if that is possible. The result is true if the machine
// restarts.
func giveUp(m trialMachine, reason string, log *slog.Logger) bool {
	if err := previous(m); err != nil {
		log.Error("new system image stays, as there is no way back", "error", err, "problem", reason)
		return false
	}
	if err := m.GaveUp(reason); err != nil {
		log.Error("the previous version will not know why this one was not kept", "error", err)
	}
	if err := m.Reboot(); err != nil {
		log.Error("reboot failed", "error", err)
		return false
	}
	log.Error("returning to the previous system image", "problem", reason)
	return true
}

// previous tells why the next start would not lead to the previous version, if so.
func previous(m trialMachine) error {
	l, err := m.Slots()
	if err != nil {
		return err
	}
	err = errors.New("the other slot is not the default")
	for _, s := range l {
		switch {
		case s.Running && s.Next:
			// The boot loader could not clear its variable, and would start this one again and again.
			return errors.New("the boot loader cannot write to the disk")
		case s.Running || !s.Default:
		case !s.Startable:
			err = fmt.Errorf("slot %s: %s", s.Name, s.Error)
		default:
			err = nil
		}
	}
	return err
}
