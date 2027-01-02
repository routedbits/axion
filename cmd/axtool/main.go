// Command axtool prepares release files at build time.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/routedbits/axion/internal/image"
)

const usage = `Usage:
  axtool keygen <private-key> <public-key>            create a signing key unless it exists
  axtool sign <private-key> <version> <squashfs> <bundle>
  axtool disk <public-keys> <assets> <bundle> <disk-image>
  axtool lock <alpine-release>                        write build/packages.lock with the newest versions
  axtool fetch [<set>...]                             download locked packages to cache/apk
  axtool audit                                        look for updates and known vulnerabilities
  axtool sbom <file> <version> <program> <set>...     list what an image consists of
  axtool licenses <file> <version> <program> <database> <set>...
                                                      write the license texts of an image; the
                                                      database is that of the packages in its base
  axtool sources <directory> <database>               download the source of all packages that ship
  axtool bpf <object> <section> <file>                take a program for the kernel out of an object
`

func main() {
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flag.Parse()
	a := flag.Args()
	var err error
	switch {
	case len(a) == 3 && a[0] == "keygen":
		err = keygen(a[1], a[2])
	case len(a) == 5 && a[0] == "sign":
		err = sign(a[1], a[2], a[3], a[4])
	case len(a) == 5 && a[0] == "disk":
		err = disk(a[1], a[2], a[3], a[4])
	case len(a) == 4 && a[0] == "bpf":
		err = bpf(a[1], a[2], a[3])
	default:
		known := false
		if known, err = packageCommand(a); !known {
			flag.Usage()
			os.Exit(2)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "axtool:", err)
		os.Exit(1)
	}
}

func readKey(file string, size int) ([]byte, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	k, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(b)))
	if err != nil || len(k) != size {
		return nil, fmt.Errorf("%s: not a key", file)
	}
	return k, nil
}

func keygen(private, public string) error {
	seed, err := readKey(private, ed25519.SeedSize)
	if errors.Is(err, fs.ErrNotExist) {
		seed = make([]byte, ed25519.SeedSize)
		_, _ = rand.Read(seed) // never fails
		err = errors.Join(os.MkdirAll(filepath.Dir(private), 0o700),
			os.WriteFile(private, []byte(base64.StdEncoding.EncodeToString(seed)+"\n"), 0o600))
	}
	if err != nil {
		return err
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	return os.WriteFile(public, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644)
}

func sign(private, version, squashfs, bundle string) error {
	seed, err := readKey(private, ed25519.SeedSize)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(squashfs)
	if err != nil {
		return err
	}
	// mksquashfs pads the file to 4 KiB, the superblock has the real size.
	b = bytes.TrimRight(b, "\x00")
	b = append(b, make([]byte, (4096-len(b)%4096)%4096)...)
	f, err := os.Create(bundle)
	if err != nil {
		return err
	}
	err = image.WriteBundle(f, b, version, time.Now(), ed25519.NewKeyFromSeed(seed))
	return errors.Join(err, f.Close())
}

func disk(trusted, assets, bundle, out string) error {
	keys, err := image.ReadKeys(trusted)
	if err != nil {
		return err
	}
	b, err := os.Open(bundle)
	if err != nil {
		return err
	}
	defer func() { _ = b.Close() }()
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	err = f.Truncate(image.MinDiskSize)
	if err == nil {
		_, err = image.Install(f, image.MinDiskSize, os.DirFS(assets), b, keys, rand.Reader)
	}
	return errors.Join(err, f.Close())
}
