package clock

import (
	"time"

	"golang.org/x/sys/unix"
)

// System is the clock of the machine. The kernel also writes it to the
// hardware clock while it is synchronized.
type System struct{}

const (
	maxConstant = 10
	microsecond = int64(time.Microsecond)
)

// Slew implements Kernel.
func (System) Slew(offset time.Duration, constant int, precision time.Duration) error {
	_, err := unix.Adjtimex(&unix.Timex{
		Modes:  unix.ADJ_OFFSET | unix.ADJ_STATUS | unix.ADJ_TIMECONST | unix.ADJ_NANO | unix.ADJ_MAXERROR | unix.ADJ_ESTERROR,
		Offset: int64(offset), Status: unix.STA_PLL, Constant: int64(min(max(constant, 0), maxConstant)),
		Maxerror: int64(precision) / microsecond, Esterror: int64(precision) / microsecond,
	})
	return err
}

// Step implements Kernel.
func (System) Step(offset time.Duration) error {
	sec, nsec := int64(offset/time.Second), int64(offset%time.Second)
	if nsec < 0 {
		sec, nsec = sec-1, nsec+int64(time.Second)
	}
	_, err := unix.Adjtimex(&unix.Timex{Modes: unix.ADJ_SETOFFSET | unix.ADJ_NANO, Time: unix.Timeval{Sec: sec, Usec: nsec}})
	return err
}
