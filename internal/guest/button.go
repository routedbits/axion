package guest

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"
)

// Of linux/input-event-codes.h.
const (
	eventKey  = 1
	keyPower  = 116
	eventSize = 24 // two numbers of 8 bytes for the time, then type, code, value
)

// Buttons returns the devices of power buttons. Hypervisors press a virtual one
// to turn a machine off. Keyboards are not among them.
func Buttons(sys, dev string) (out []string) {
	names, _ := filepath.Glob(filepath.Join(sys, "class/input/event*/device/name")) // the pattern is valid
	for _, n := range names {
		if read(n) == "Power Button" {
			out = append(out, filepath.Join(dev, "input", filepath.Base(filepath.Dir(filepath.Dir(n)))))
		}
	}
	return out
}

// WatchButton calls press whenever somebody uses the power button, until ctx
// ends or the device is gone.
func WatchButton(ctx context.Context, dev string, log *slog.Logger, press func() error) error {
	f, err := os.Open(dev)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	defer context.AfterFunc(ctx, func() { _ = f.Close() })()
	for {
		var e [eventSize]byte
		if _, err := io.ReadFull(f, e[:]); err != nil {
			if ctx.Err() != nil || errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		kind, code, value := binary.LittleEndian.Uint16(e[16:]), binary.LittleEndian.Uint16(e[18:]), binary.LittleEndian.Uint32(e[20:])
		if kind != eventKey || code != keyPower || value != 1 {
			continue
		}
		log.Warn("the power button was pressed, turning the machine off", "at", time.Now().UTC().Format(time.DateTime))
		if err := press(); err != nil {
			log.Error("cannot turn the machine off", "error", err)
		}
	}
}
