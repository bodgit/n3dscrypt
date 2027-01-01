package n3dscrypt

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

// A console database such as certs.db is a DIFF container. Its partition
// holds a DPFS tree, which keeps two copies of each block and bitmaps
// choosing between them, and inside that an IVFC hash tree whose last level
// is the file itself.
const (
	diffHeader      = 0x100
	diffHeaderSize  = 0x5c
	difiSize        = 0x44
	ivfcLevels      = 4
	ivfcSize        = 0x78
	dpfsLevels      = 3
	dpfsSize        = 0x50
	levelDescriptor = 0x18
)

// sub returns b[off:off+size], or an error if that is out of range.
func sub(b []byte, off, size uint64) ([]byte, error) {
	if off > uint64(len(b)) || size > uint64(len(b))-off {
		return nil, fmt.Errorf("%w: offset %#x size %#x out of range", ErrInvalidCerts, off, size)
	}

	return b[off : off+size], nil
}

type level struct {
	offset, size uint64
	blockLog     uint32
}

func (l level) blockSize() (uint64, error) {
	if l.blockLog < 1 || l.blockLog > 30 { //nolint:mnd
		return 0, fmt.Errorf("%w: block size 2^%d", ErrInvalidCerts, l.blockLog)
	}

	return 1 << l.blockLog, nil
}

func parseLevels(b []byte, n int) []level {
	levels := make([]level, n)

	for i := range levels {
		e := b[i*levelDescriptor:]
		levels[i] = level{
			offset:   binary.LittleEndian.Uint64(e),
			size:     binary.LittleEndian.Uint64(e[8:]),
			blockLog: binary.LittleEndian.Uint32(e[16:]),
		}
	}

	return levels
}

type difi struct {
	ivfc       []level
	masterHash []byte
	dpfs       []level
	external   bool
	selector   byte
	l4Offset   uint64
}

func parseDIFI(t []byte) (*difi, error) {
	if len(t) < difiSize || string(t[:4]) != "DIFI" {
		return nil, fmt.Errorf("%w: missing DIFI header", ErrInvalidCerts)
	}

	u64 := func(off int) uint64 { return binary.LittleEndian.Uint64(t[off:]) }

	ivfc, err := sub(t, u64(0x08), u64(0x10))
	if err != nil {
		return nil, err
	}

	dpfs, err := sub(t, u64(0x18), u64(0x20))
	if err != nil {
		return nil, err
	}

	master, err := sub(t, u64(0x28), u64(0x30))
	if err != nil {
		return nil, err
	}

	if len(ivfc) < ivfcSize || string(ivfc[:4]) != "IVFC" || len(dpfs) < dpfsSize || string(dpfs[:4]) != "DPFS" {
		return nil, fmt.Errorf("%w: missing IVFC or DPFS header", ErrInvalidCerts)
	}

	return &difi{
		ivfc:       parseLevels(ivfc[0x10:], ivfcLevels),
		masterHash: master,
		dpfs:       parseLevels(dpfs[0x08:], dpfsLevels),
		external:   t[0x38] != 0,
		selector:   t[0x39],
		l4Offset:   u64(0x3c),
	}, nil
}

// readDIFF returns the file stored in the DIFF container b, checking every
// hash on the way. The file starts with a 16-byte header whose third word
// is the size of the data after it.
func readDIFF(b []byte) ([]byte, error) {
	hdr, err := sub(b, diffHeader, diffHeaderSize)
	if err != nil || string(hdr[:4]) != "DIFF" {
		return nil, fmt.Errorf("%w: missing DIFF header", ErrInvalidCerts)
	}

	d, err := activeTable(b, hdr)
	if err != nil {
		return nil, err
	}

	part, err := sub(b, binary.LittleEndian.Uint64(hdr[0x20:]), binary.LittleEndian.Uint64(hdr[0x28:]))
	if err != nil {
		return nil, err
	}

	l3, err := readDPFS(part, d)
	if err != nil {
		return nil, err
	}

	data, checked, err := readIVFC(part, l3, d)
	if err != nil {
		return nil, err
	}

	return checkedFile(data, checked)
}

// checkedFile returns the file at the start of data, which must have been
// checked throughout.
func checkedFile(data []byte, checked func(uint64) bool) ([]byte, error) {
	if len(data) < 0x10 {
		return nil, fmt.Errorf("%w: file too short", ErrInvalidCerts)
	}

	size := uint64(0x10) + uint64(binary.LittleEndian.Uint32(data[8:]))
	if size > uint64(len(data)) {
		return nil, fmt.Errorf("%w: file size %#x out of range", ErrInvalidCerts, size)
	}

	for off := range size {
		if !checked(off) {
			return nil, fmt.Errorf("%w: unchecked block at %#x", ErrInvalidCerts, off)
		}
	}

	return data[:size], nil
}

// activeTable returns the active partition table. It is the primary one
// unless the DIFF header says otherwise, and the header holds its hash.
func activeTable(b, hdr []byte) (*difi, error) {
	offset := binary.LittleEndian.Uint64(hdr[0x10:])
	if hdr[0x30] != 0 {
		offset = binary.LittleEndian.Uint64(hdr[0x08:])
	}

	table, err := sub(b, offset, binary.LittleEndian.Uint64(hdr[0x18:]))
	if err != nil {
		return nil, err
	}

	if sum := sha256.Sum256(table); !bytes.Equal(sum[:], hdr[0x34:0x54]) {
		return nil, fmt.Errorf("%w: DIFF partition table", ErrHashMismatch)
	}

	return parseDIFI(table)
}

// readDPFS returns the current contents of the last DPFS level. Each level
// holds two copies of its data; a bit in the level above picks the copy of
// each block, and the selector picks the copy of the first level.
func readDPFS(part []byte, d *difi) ([]byte, error) {
	l1 := d.dpfs[0]

	data, err := sub(part, l1.offset+uint64(d.selector&1)*l1.size, l1.size)
	if err != nil {
		return nil, err
	}

	for _, l := range d.dpfs[1:] {
		bs, err := l.blockSize()
		if err != nil {
			return nil, err
		}

		next := make([]byte, 0, l.size)

		for i := uint64(0); i < l.size; i += bs {
			block := i / bs

			word := block / 32 //nolint:mnd
			if word*4+4 > uint64(len(data)) {
				return nil, fmt.Errorf("%w: DPFS bitmap too short", ErrInvalidCerts)
			}

			copyIndex := binary.LittleEndian.Uint32(data[word*4:]) >> (31 - block%32) & 1 //nolint:mnd

			chunk, err := sub(part, l.offset+uint64(copyIndex)*l.size+i, min(bs, l.size-i))
			if err != nil {
				return nil, err
			}

			next = append(next, chunk...)
		}

		data = next
	}

	return data, nil
}

// readIVFC returns the last IVFC level after checking it against the hash
// tree, and a function reporting whether the block at an offset was
// checked.
func readIVFC(part, l3 []byte, d *difi) ([]byte, func(uint64) bool, error) {
	levels := make([][]byte, ivfcLevels)

	for i, l := range d.ivfc {
		// The last level may be stored outside the DPFS tree.
		src, off := l3, l.offset
		if i == ivfcLevels-1 && d.external {
			src, off = part, d.l4Offset
		}

		data, err := sub(src, off, l.size)
		if err != nil {
			return nil, nil, err
		}

		levels[i] = data
	}

	// The master hash is in the partition table, which has been checked.
	hashes := d.masterHash
	checked := func(uint64) bool { return true }

	for i, data := range levels {
		var err error

		checked, err = checkBlocks(fmt.Sprintf("IVFC level %d", i+1), data, d.ivfc[i], hashes, checked)
		if err != nil {
			return nil, nil, err
		}

		hashes = data
	}

	return hashes, checked, nil
}

// checkBlocks checks each block of data against its hash in hashes. A
// hash is only used if trusted says the block it is in was itself checked,
// and an all-zero hash marks a block that has never been written. It
// returns whether the block at each offset was checked.
func checkBlocks(
	name string, data []byte, l level, hashes []byte, trusted func(uint64) bool,
) (func(uint64) bool, error) {
	bs, err := l.blockSize()
	if err != nil {
		return nil, err
	}

	var zero [sha256.Size]byte

	checked := make([]bool, (uint64(len(data))+bs-1)/bs)

	for i := range checked {
		off := uint64(i) * sha256.Size

		want, err := sub(hashes, off, sha256.Size)
		if err != nil {
			return nil, err
		}

		if !trusted(off) || bytes.Equal(want, zero[:]) {
			continue
		}

		// A short last block is hashed as if padded with zeros.
		block := make([]byte, bs)
		copy(block, data[uint64(i)*bs:])

		if sum := sha256.Sum256(block); !bytes.Equal(sum[:], want) {
			return nil, fmt.Errorf("%w: %s block %d", ErrHashMismatch, name, i)
		}

		checked[i] = true
	}

	return func(off uint64) bool {
		i := off / bs

		return i < uint64(len(checked)) && checked[i]
	}, nil
}
