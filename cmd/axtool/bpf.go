package main

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
)

// bpf writes the instructions of a program for the kernel, which a compiler has made, to a
// file. References to maps become their numbers, so that nothing else is needed from the
// object.
func bpf(object, section, to string) error {
	f, err := elf.Open(object)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	s := f.Section(section)
	if s == nil {
		return fmt.Errorf("%s has no section %s", object, section)
	}
	code, err := s.Data()
	if err != nil {
		return err
	}
	symbols, err := f.Symbols()
	if err != nil {
		return err
	}
	if r := f.Section(".rel" + section); r != nil {
		relocations, err := r.Data()
		if err != nil {
			return err
		}
		const (
			size    = 16
			mapSize = 20 // struct map in the source
			toMap   = 1  // BPF_PSEUDO_MAP_FD
		)
		for ; len(relocations) >= size; relocations = relocations[size:] {
			at, info := binary.LittleEndian.Uint64(relocations), binary.LittleEndian.Uint64(relocations[8:])
			x := symbols[info>>32-1]
			if int(x.Section) >= len(f.Sections) || f.Sections[x.Section].Name != "maps" || at+8 > uint64(len(code)) {
				return errors.New("the program refers to something that is not a map: " + strings.TrimSpace(x.Name))
			}
			code[at+1] = code[at+1]&0xf | toMap<<4
			binary.LittleEndian.PutUint32(code[at+4:], uint32(x.Value/mapSize))
		}
	}
	return os.WriteFile(to, code, 0o644)
}
