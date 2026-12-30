package clock

import (
	"errors"
	"os"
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

// Save implements Kernel.
func (System) Save(t time.Time) error {
	f, err := os.OpenFile("/dev/rtc0", os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	t = t.UTC()
	err = unix.IoctlSetRTCTime(int(f.Fd()), &unix.RTCTime{Sec: int32(t.Second()), Min: int32(t.Minute()), Hour: int32(t.Hour()),
		Mday: int32(t.Day()), Mon: int32(t.Month()) - 1, Year: int32(t.Year()) - 1900})
	return errors.Join(err, f.Close())
}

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
