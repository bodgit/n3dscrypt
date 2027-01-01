package n3dscrypt

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"
)

// Offsets of fields in an NCSD header.
const (
	ncsdUnitSize   = 0x18e
	ncsdPartitions = 0x120
	ncsdMaxParts   = 8

	// A cartridge image keeps a copy of bytes 0x100-0x1FF of the first
	// partition's header, as it was when encrypted.
	ncsdCardCopy     = 0x1100
	ncsdCardCopySize = headerSize - magicOffset
)

const bufferSize = 256 << 10

// A segment is a range of the file covered by one AES-CTR keystream.
type segment struct {
	start, end int64
	key, ctr   [keySize]byte
	base       int64 // file offset where the counter is ctr
	stream     cipher.Stream
}

// A check verifies the SHA-256 of a range of plaintext.
type check struct {
	name       string
	start, end int64
	hash       hash.Hash
	want       []byte
}

// A hook is called with the bytes at a fixed offset once they have been
// converted, to parse a header and work out what follows.
type hook struct {
	at, size int64
	fn       func(plain, out []byte) error
}

type converter struct {
	r       io.Reader
	keys    *Keys
	decrypt bool
	method  *Method

	firstPartition int64
	cardCopy       []byte

	state    State
	pos      int64
	buf      []byte
	out      []byte
	eof      bool
	segments []*segment
	checks   []*check
	hooks    []hook
}

func (c *converter) addHook(h hook) error {
	if h.at < c.pos {
		return fmt.Errorf("%w: overlapping regions at %#x", ErrInvalidNCCH, h.at)
	}

	c.hooks = append(c.hooks, h)
	slices.SortStableFunc(c.hooks, func(a, b hook) int { return int(a.at - b.at) })

	return nil
}

func (c *converter) addSegment(s *segment) {
	if s.end <= s.start {
		return
	}

	c.segments = append(c.segments, s)
	slices.SortStableFunc(c.segments, func(a, b *segment) int { return int(a.start - b.start) })
}

func (c *converter) addCheck(name string, start, end int64, want []byte) {
	if end <= start {
		return
	}

	c.checks = append(c.checks, &check{
		name:  name,
		start: start,
		end:   end,
		hash:  sha256.New(),
		want:  slices.Clone(want),
	})
}

func (c *converter) xor(b []byte) {
	start, end := c.pos, c.pos+int64(len(b))

	for _, s := range c.segments {
		if s.start >= end {
			break
		}

		lo, hi := max(s.start, start), min(s.end, end)
		if lo >= hi {
			continue
		}

		if s.stream == nil {
			s.stream = newStream(s.key, s.ctr, lo-s.base)
		}

		s.stream.XORKeyStream(b[lo-start:hi-start], b[lo-start:hi-start])
	}
}

func (c *converter) feed(b []byte) {
	start, end := c.pos, c.pos+int64(len(b))

	for _, k := range c.checks {
		lo, hi := max(k.start, start), min(k.end, end)
		if lo < hi {
			k.hash.Write(b[lo-start : hi-start])
		}
	}
}

// transform converts b, which sits at the current position, in place and
// returns a copy of its plaintext if keep is set.
func (c *converter) transform(b []byte, keep bool) ([]byte, error) {
	var plain []byte

	if !c.decrypt {
		c.feed(b)

		if keep {
			plain = slices.Clone(b)
		}
	}

	c.xor(b)

	if c.decrypt {
		c.feed(b)

		if keep {
			plain = slices.Clone(b)
		}
	}

	c.pos += int64(len(b))

	c.segments = slices.DeleteFunc(c.segments, func(s *segment) bool { return s.end <= c.pos })

	var err error

	c.checks = slices.DeleteFunc(c.checks, func(k *check) bool {
		if k.end > c.pos {
			return false
		}

		if got := k.hash.Sum(nil); !bytes.Equal(got, k.want) && err == nil {
			err = fmt.Errorf("%w: %s", ErrHashMismatch, k.name)
		}

		return true
	})

	return plain, err
}

func (c *converter) fill() error {
	switch {
	case c.eof:
		if len(c.hooks) > 0 || len(c.segments) > 0 || len(c.checks) > 0 {
			return io.ErrUnexpectedEOF
		}

		return io.EOF
	case len(c.hooks) > 0 && c.hooks[0].at == c.pos:
		return c.runHook()
	default:
		return c.readData()
	}
}

// readData reads and converts data up to the next hook.
func (c *converter) readData() error {
	b := c.buf
	if len(c.hooks) > 0 {
		if d := c.hooks[0].at - c.pos; d < int64(len(b)) {
			b = b[:d]
		}
	}

	n, err := c.r.Read(b)
	if n > 0 {
		if _, err := c.transform(b[:n], false); err != nil {
			return err
		}

		c.out = b[:n]
	}

	switch {
	case errors.Is(err, io.EOF):
		c.eof = true

		if n == 0 {
			return c.fill()
		}
	case err != nil:
		return fmt.Errorf("n3dscrypt: reading ROM: %w", err)
	}

	return nil
}

// runHook reads and converts the header the next hook wants, then calls it.
func (c *converter) runHook() error {
	h := c.hooks[0]
	c.hooks = c.hooks[1:]

	b := make([]byte, h.size)
	if _, err := io.ReadFull(c.r, b); err != nil {
		if errors.Is(err, io.EOF) {
			return io.ErrUnexpectedEOF
		}

		return fmt.Errorf("n3dscrypt: reading ROM: %w", err)
	}

	plain, err := c.transform(b, true)
	if err != nil {
		return err
	}

	if err := h.fn(plain, b); err != nil {
		return err
	}

	c.out = b

	return nil
}

// start reads the first header and converts up to the end of the first
// NCCH header, returning the converted bytes.
func (c *converter) start() ([]byte, error) {
	hdr := make([]byte, headerSize)

	n, err := io.ReadFull(c.r, hdr)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("n3dscrypt: reading ROM: %w", err)
	}

	c.pos = int64(n)

	if n < headerSize {
		c.eof = true

		return hdr[:n], nil
	}

	magic := hdr[magicOffset : magicOffset+len(magicNCSD)]

	if bytes.Equal(magic, []byte(magicNCCH)) {
		return hdr, c.ncch(0, slices.Clone(hdr), hdr)
	}

	if !bytes.Equal(magic, []byte(magicNCSD)) {
		return hdr, nil
	}

	if err := c.ncsd(hdr); err != nil {
		return nil, err
	}

	return c.untilState(hdr)
}

// untilState converts until the first partition has decided the state,
// appending the output to prefix.
func (c *converter) untilState(prefix []byte) ([]byte, error) {
	for c.state == None && len(c.hooks) > 0 {
		if err := c.fill(); err != nil {
			return nil, err
		}

		prefix = append(prefix, c.out...)
		c.out = nil
	}

	return prefix, nil
}

func (c *converter) ncsd(hdr []byte) error {
	unit := int64(baseMediaUnit) << hdr[ncsdUnitSize]
	c.firstPartition = -1

	for i := range ncsdMaxParts {
		e := hdr[ncsdPartitions+i*8:]

		offset := int64(binary.LittleEndian.Uint32(e)) * unit
		if binary.LittleEndian.Uint32(e[4:]) == 0 {
			continue
		}

		if i == 0 {
			c.firstPartition = offset

			if offset >= ncsdCardCopy+ncsdCardCopySize {
				if err := c.addHook(hook{
					at:   ncsdCardCopy,
					size: ncsdCardCopySize,
					fn: func(plain, _ []byte) error {
						c.cardCopy = plain

						return nil
					},
				}); err != nil {
					return err
				}
			}
		}

		if err := c.addHook(hook{
			at:   offset,
			size: headerSize,
			fn:   func(plain, out []byte) error { return c.ncch(offset, plain, out) },
		}); err != nil {
			return err
		}
	}

	return nil
}

func (c *converter) ncch(base int64, plain, out []byte) error {
	h := ncch(plain)
	if !h.valid() {
		return fmt.Errorf("%w: at %#x", ErrInvalidNCCH, base)
	}

	if c.state == None {
		c.state = Decrypted
		if h.encrypted() {
			c.state = Encrypted
		}
	}

	// Nothing to do if the partition is already in the wanted form.
	if h.encrypted() != c.decrypt {
		return nil
	}

	method, bits := c.target(base, h)

	primary, secondary, err := h.keys(c.keys, method, bits)
	if err != nil {
		return fmt.Errorf("partition at %#x: %w", base, err)
	}

	flags := out[ncchFlags:]
	if c.decrypt {
		flags[flagMethod] = byte(MethodOriginal)
		flags[flagBits] = bits&^(bitFixedKey|bitSeed) | bitNoCrypto
	} else {
		flags[flagMethod] = byte(method)
		flags[flagBits] = bits
	}

	c.regions(base, h, primary, secondary)

	if offset, size, hashed := h.exefs(); size > 0 {
		e := &exefs{
			start:     base + offset,
			end:       base + offset + size,
			ctr:       h.counter(ctrExeFS, offset),
			primary:   primary,
			secondary: secondary,
		}

		c.addSegment(e.segment(e.start, e.start+exefsHeaderSize, primary))
		c.addCheck("ExeFS superblock", e.start, e.start+hashed, h[ncchExeFSHash:ncchExeFSHash+sha256.Size])

		return c.addHook(hook{
			at:   e.start,
			size: exefsHeaderSize,
			fn:   func(plain, _ []byte) error { return c.exefs(e, plain) },
		})
	}

	return nil
}

// target returns the encryption method and flags[7] of the encrypted form
// of the partition at base. When encrypting, decrypting will have cleared
// the method and some flags, so they are restored from the copy of the
// first partition's header kept in a cartridge image, unless WithMethod
// was given.
func (c *converter) target(base int64, h ncch) (Method, byte) {
	if c.decrypt {
		return h.method(), h.flags()
	}

	method, bits := h.method(), h.flags()&^bitNoCrypto

	if cp := c.cardCopy; cp != nil && base == c.firstPartition &&
		bytes.Equal(cp[ncchPartitionID-magicOffset:ncchPartitionID-magicOffset+8], h[ncchPartitionID:ncchPartitionID+8]) &&
		cp[ncchFlags-magicOffset+flagBits]&bitNoCrypto == 0 {
		method, bits = Method(cp[ncchFlags-magicOffset+flagMethod]), cp[ncchFlags-magicOffset+flagBits]
	}

	if c.method != nil {
		method = *c.method
	}

	return method, bits
}

// regions sets up the extended header and RomFS of a partition at base.
func (c *converter) regions(base int64, h ncch, primary, secondary [keySize]byte) {
	if h.exheaderSize() > 0 {
		start := base + exheaderOffset
		c.addSegment(&segment{
			start: start,
			end:   start + exheaderCryptSize,
			key:   primary,
			ctr:   h.counter(ctrExheader, exheaderOffset),
			base:  start,
		})
		c.addCheck("extended header", start, start+h.exheaderSize(), h[ncchExheaderHash:ncchExheaderHash+sha256.Size])
	}

	if offset, size, hashed := h.romfs(); size > 0 {
		start := base + offset
		c.addSegment(&segment{
			start: start,
			end:   start + size,
			key:   secondary,
			ctr:   h.counter(ctrRomFS, offset),
			base:  start,
		})
		c.addCheck("RomFS superblock", start, start+hashed, h[ncchRomFSHash:ncchRomFSHash+sha256.Size])
	}
}

type exefs struct {
	start, end         int64
	ctr                [keySize]byte
	primary, secondary [keySize]byte
}

func (e *exefs) segment(start, end int64, key [keySize]byte) *segment {
	return &segment{start: start, end: end, key: key, ctr: e.ctr, base: e.start}
}

// exefs works out the keystreams for the files in an ExeFS once its header
// has been converted. The ExeFS is encrypted with the primary key, except
// that every file other than icon and banner, in practice .code, uses the
// secondary key for exactly its size; padding after a file keeps the primary
// key.
func (c *converter) exefs(e *exefs, hdr []byte) error {
	files := exefsEntries(hdr)
	slices.SortFunc(files, func(a, b exefsFile) int { return int(a.offset - b.offset) })

	pos, prev := e.start+exefsHeaderSize, e.start+exefsHeaderSize

	for _, f := range files {
		start := e.start + f.offset
		end := start + f.size

		if end > e.end || start < prev {
			return fmt.Errorf("%w: ExeFS file %q out of range", ErrInvalidNCCH, f.name)
		}

		prev = end

		c.addCheck("ExeFS "+f.name, start, end, f.hash)

		if f.name == "icon" || f.name == "banner" {
			continue
		}

		if start > pos {
			c.addSegment(e.segment(pos, start, e.primary))
		}

		c.addSegment(e.segment(start, end, e.secondary))

		pos = end
	}

	if pos < e.end {
		c.addSegment(e.segment(pos, e.end, e.primary))
	}

	return nil
}

func newStream(key, ctr [keySize]byte, skip int64) cipher.Stream {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic(err) // the key is always 16 bytes
	}

	hi := binary.BigEndian.Uint64(ctr[:8])
	lo := binary.BigEndian.Uint64(ctr[8:])

	n := uint64(skip / aes.BlockSize) //nolint:gosec
	if lo += n; lo < n {
		hi++
	}

	var iv [aes.BlockSize]byte

	binary.BigEndian.PutUint64(iv[:8], hi)
	binary.BigEndian.PutUint64(iv[8:], lo)

	s := cipher.NewCTR(block, iv[:])

	if r := skip % aes.BlockSize; r != 0 {
		var discard [aes.BlockSize]byte
		s.XORKeyStream(discard[:r], discard[:r])
	}

	return s
}
