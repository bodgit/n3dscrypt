package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/bodgit/n3dscrypt"
)

var errSameFile = errors.New("source and target are the same file")

// conversion is either decryption or encryption.
type conversion struct {
	decrypt bool
	keys    *n3dscrypt.Keys
	opts    []n3dscrypt.Option
}

func (c conversion) newReader(r io.Reader) (*n3dscrypt.Reader, error) {
	if c.decrypt {
		return n3dscrypt.NewDecryptReader(r, c.keys) //nolint:wrapcheck
	}

	return n3dscrypt.NewEncryptReader(r, c.keys, c.opts...) //nolint:wrapcheck
}

// warning returns why a ROM in state was not converted, if it wasn't.
func (c conversion) warning(state n3dscrypt.State) string {
	from, to := n3dscrypt.Decrypted, "encrypt"
	if c.decrypt {
		from, to = n3dscrypt.Encrypted, "decrypt"
	}

	if state == from {
		return ""
	}

	if state == n3dscrypt.None {
		return "not a 3DS ROM, copied unchanged"
	}

	return fmt.Sprintf("already %s, nothing to %s", state, to)
}

func sameFile(a, b string) bool {
	if a == stdio || b == stdio {
		return false
	}

	ai, err := os.Stat(a)
	if err != nil {
		return false
	}

	bi, err := os.Stat(b)
	if err != nil {
		return false
	}

	return os.SameFile(ai, bi)
}

// convertFile converts src to dst. Either can be "-" for stdin or stdout and
// src can also be an archive containing one ROM.
func (c conversion) convertFile(src, dst string, stdout io.Writer) (n3dscrypt.State, error) {
	if sameFile(src, dst) {
		return n3dscrypt.None, errSameFile
	}

	rc, err := openSource(src)
	if err != nil {
		return n3dscrypt.None, err
	}

	defer func() {
		_ = rc.Close()
	}()

	r, err := c.newReader(rc)
	if err != nil {
		return n3dscrypt.None, fmt.Errorf("reading %s: %w", src, err)
	}

	err = writeTarget(dst, stdout, func(w io.Writer) error {
		_, err := io.Copy(w, r)

		return err //nolint:wrapcheck
	})

	return r.State(), err
}

// writeTarget calls write with path opened for writing, or with stdout if
// path is "-". A file is removed again on error so a partial one is never
// left behind.
func writeTarget(path string, stdout io.Writer, write func(io.Writer) error) (err error) {
	if path == stdio {
		w := bufio.NewWriterSize(stdout, bufferSize)

		if err := write(w); err != nil {
			return fmt.Errorf("writing: %w", err)
		}

		if err := w.Flush(); err != nil {
			return fmt.Errorf("writing: %w", err)
		}

		return nil
	}

	f, err := os.Create(filepath.Clean(path))
	if err != nil {
		return fmt.Errorf("creating target: %w", err)
	}

	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("closing target: %w", cerr)
		}

		if err != nil {
			_ = os.Remove(path)
		}
	}()

	w := bufio.NewWriterSize(f, bufferSize)

	if err := write(w); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}

	if err := w.Flush(); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}

	return nil
}

const bufferSize = 1 << 20

// ciaBuild builds CIAs.
type ciaBuild struct {
	certs   *n3dscrypt.Certs
	keys    *n3dscrypt.Keys
	decrypt bool
}

// build writes a CIA made from src to dst. Either can be "-" for stdin or
// stdout and src can also be an archive containing one ROM.
func (c ciaBuild) build(src, dst string, stdout io.Writer) error {
	if sameFile(src, dst) {
		return errSameFile
	}

	f, size, err := c.open(src)
	if err != nil {
		return err
	}

	defer func() {
		_ = f.Close()
	}()

	return writeTarget(dst, stdout, func(w io.Writer) error {
		return n3dscrypt.WriteCIA(w, f, size, c.certs, c.keys)
	})
}

// readerAtCloser is a ROM that can be read at any offset.
type readerAtCloser interface {
	io.ReaderAt
	io.Closer
}

// open opens src for reading at any offset. A ROM file is used as it is;
// anything else is first copied to a temporary file, decrypting it on the
// way if need be, which is removed again when closed.
func (c ciaBuild) open(src string) (readerAtCloser, int64, error) {
	if src != stdio && !isArchive(src) && !c.decrypt {
		f, err := os.Open(filepath.Clean(src))
		if err != nil {
			return nil, 0, fmt.Errorf("opening source: %w", err)
		}

		fi, err := f.Stat()
		if err != nil {
			_ = f.Close()

			return nil, 0, fmt.Errorf("opening source: %w", err)
		}

		return f, fi.Size(), nil
	}

	rc, err := openSource(src)
	if err != nil {
		return nil, 0, err
	}

	defer func() {
		_ = rc.Close()
	}()

	var r io.Reader = rc

	if c.decrypt {
		if r, err = n3dscrypt.NewDecryptReader(rc, c.keys); err != nil {
			return nil, 0, fmt.Errorf("reading %s: %w", src, err)
		}
	}

	return tempCopy(src, r)
}

// tempFile is a temporary file, removed when closed.
type tempFile struct {
	*os.File
}

func (f tempFile) Close() error {
	return errors.Join(f.File.Close(), os.Remove(f.Name()))
}

func tempCopy(src string, r io.Reader) (readerAtCloser, int64, error) {
	f, err := os.CreateTemp("", "n3dscrypt-*.3ds")
	if err != nil {
		return nil, 0, fmt.Errorf("creating temporary file: %w", err)
	}

	t := tempFile{f}

	size, err := io.Copy(f, r)
	if err != nil {
		_ = t.Close()

		return nil, 0, fmt.Errorf("copying %s to temporary file: %w", src, err)
	}

	return t, size, nil
}

// Offsets and flags in NCSD and NCCH headers, used by info.
const (
	headerSize      = 0x200
	magicOffset     = 0x100
	ncsdPartitions  = 0x120
	ncsdUnitSize    = 0x18e
	ncsdCardCopy    = 0x1100 // the first partition's encrypted header from 0x100
	ncchProgramID   = 0x118
	ncchProductCode = 0x150
	ncchFlags       = 0x188
	flagMethod      = 3
	flagBits        = 7
	bitFixedKey     = 0x01
	bitNoCrypto     = 0x04
	bitSeed         = 0x20
	baseMediaUnit   = 0x200
	maxUnitShift    = 16
	maxFirstOffset  = 64 << 20
)

const notROM = "not a 3DS ROM"

// describe reads the headers of the ROM in r and describes its first
// partition.
func describe(r io.Reader) (string, error) {
	hdr := make([]byte, headerSize)

	if _, err := io.ReadFull(r, hdr); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return notROM, nil
		}

		return "", err //nolint:wrapcheck
	}

	var ncch, card []byte

	switch string(hdr[magicOffset : magicOffset+4]) {
	case "NCCH":
		ncch = hdr
	case "NCSD":
		var err error

		if ncch, card, err = firstPartition(r, hdr); err != nil || ncch == nil {
			return notROM, err
		}
	default:
		return notROM, nil
	}

	return fmt.Sprintf("%s; title %016X, product %s", form(ncch, card),
		binary.LittleEndian.Uint64(ncch[ncchProgramID:]), cString(ncch[ncchProductCode:ncchProductCode+16])), nil
}

// form describes how the partition with header ncch is encrypted, or for a
// decrypted one with the copy card of its encrypted header, how it will be.
func form(ncch, card []byte) string {
	flags := ncch[ncchFlags : ncchFlags+8]

	var s string

	switch {
	case flags[flagBits]&bitNoCrypto == 0:
		s = "encrypted" + method(flags)
	case card != nil:
		s = "decrypted, encrypts" + method(card[ncchFlags-magicOffset:])
	default:
		s = "decrypted"
	}

	if flags[flagBits]&bitSeed != 0 {
		s += ", needs a seed (unsupported)"
	}

	return s
}

func method(flags []byte) string {
	if flags[flagBits]&bitFixedKey != 0 {
		return " with the fixed key"
	}

	return " with method " + n3dscrypt.Method(flags[flagMethod]).String()
}

// firstPartition reads on from the NCSD header hdr to the first partition's
// header, returning it and the copy of its encrypted header, or nil if it
// can't be found.
func firstPartition(r io.Reader, hdr []byte) ([]byte, []byte, error) {
	if hdr[ncsdUnitSize] > maxUnitShift {
		return nil, nil, nil
	}

	offset := int64(binary.LittleEndian.Uint32(hdr[ncsdPartitions:])) * (baseMediaUnit << hdr[ncsdUnitSize])
	if offset < ncsdCardCopy+headerSize-magicOffset || offset > maxFirstOffset {
		return nil, nil, nil
	}

	// b runs from the end of hdr to the end of the partition header.
	b := make([]byte, offset)

	if _, err := io.ReadFull(r, b); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, nil, nil
		}

		return nil, nil, err //nolint:wrapcheck
	}

	ncch := b[offset-headerSize:]
	if string(ncch[magicOffset:magicOffset+4]) != "NCCH" {
		return nil, nil, nil
	}

	card := b[ncsdCardCopy-headerSize : ncsdCardCopy-headerSize+headerSize-magicOffset]

	return ncch, card, nil
}

func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}

	return string(b)
}

// info describes every ROM in sources, including every ROM in an archive,
// to w.
func info(sources []string, w io.Writer) error {
	for _, src := range sources {
		entries := []entry{{src, func() (io.ReadCloser, error) { return openSource(src) }}}

		var closer io.Closer = io.NopCloser(nil)

		if isArchive(src) {
			var err error

			if entries, closer, err = archiveEntries(src); err != nil {
				return err
			}
		}

		err := infoEntries(entries, w)
		_ = closer.Close()

		if err != nil {
			return err
		}
	}

	return nil
}

func infoEntries(entries []entry, w io.Writer) error {
	for _, e := range entries {
		rc, err := e.open()
		if err != nil {
			return fmt.Errorf("opening %s: %w", e.name, err)
		}

		s, err := describe(rc)
		_ = rc.Close()

		if err != nil {
			return fmt.Errorf("reading %s: %w", e.name, err)
		}

		if _, err := fmt.Fprintf(w, "%s: %s\n", e.name, s); err != nil {
			return fmt.Errorf("writing: %w", err)
		}
	}

	return nil
}
