package n3dscrypt

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	headerSize    = 0x200
	baseMediaUnit = 0x200
	magicOffset   = 0x100

	// The extended header is followed by the access descriptor, and both
	// are encrypted.
	exheaderOffset    = 0x200
	exheaderCryptSize = 0x800

	exefsHeaderSize = 0x200
	exefsFiles      = 10
)

// Offsets of fields in an NCCH header.
const (
	ncchContentSize  = 0x104
	ncchPartitionID  = 0x108
	ncchVersion      = 0x112
	ncchProgramID    = 0x118
	ncchExheaderHash = 0x160
	ncchExheaderSize = 0x180
	ncchFlags        = 0x188
	ncchExeFSOffset  = 0x1a0
	ncchExeFSSize    = 0x1a4
	ncchExeFSHashLen = 0x1a8
	ncchRomFSOffset  = 0x1b0
	ncchRomFSSize    = 0x1b4
	ncchRomFSHashLen = 0x1b8
	ncchExeFSHash    = 0x1c0
	ncchRomFSHash    = 0x1e0
)

// Indexes into the NCCH flags.
const (
	flagMethod   = 3
	flagUnitSize = 6
	flagBits     = 7
)

// Bits of flags[7].
const (
	bitFixedKey = 0x01
	bitNoCrypto = 0x04
	bitSeed     = 0x20
)

// The counter type for each encrypted region.
const (
	ctrExheader = 1
	ctrExeFS    = 2
	ctrRomFS    = 3
)

// A system title's program ID has this bit set.
const programIDSystem = 0x10 << 32

const (
	magicNCSD = "NCSD"
	magicNCCH = "NCCH"
)

var (
	// ErrInvalidNCCH is returned when a partition does not have a valid
	// NCCH header.
	ErrInvalidNCCH = errors.New("n3dscrypt: invalid NCCH header")
	// ErrUnsupported is returned for partitions encrypted in a way this
	// package cannot handle, such as those that need a seed.
	ErrUnsupported = errors.New("n3dscrypt: unsupported encryption")
	// ErrHashMismatch is returned when a hash stored in an NCCH partition
	// does not match its plaintext, usually because of a wrong key.
	ErrHashMismatch = errors.New("n3dscrypt: hash mismatch")
)

// Method is an NCCH encryption method, as stored in byte 3 of the NCCH
// flags. It selects the keyslot for the secondary key, which encrypts the
// RomFS and the ExeFS .code file.
type Method uint8

// The encryption methods.
const (
	// MethodOriginal uses Slot2C for everything.
	MethodOriginal Method = 0x00
	// Method7x uses Slot25.
	Method7x Method = 0x01
	// MethodNew93 uses Slot18.
	MethodNew93 Method = 0x0a
	// MethodNew96 uses Slot1B.
	MethodNew96 Method = 0x0b
)

func (m Method) String() string {
	switch m {
	case MethodOriginal:
		return "original"
	case Method7x:
		return "7.x"
	case MethodNew93:
		return "New 3DS 9.3"
	case MethodNew96:
		return "New 3DS 9.6"
	default:
		return fmt.Sprintf("unknown (%#02x)", uint8(m))
	}
}

func (m Method) slot() (Slot, error) {
	switch m {
	case MethodOriginal:
		return Slot2C, nil
	case Method7x:
		return Slot25, nil
	case MethodNew93:
		return Slot18, nil
	case MethodNew96:
		return Slot1B, nil
	default:
		return 0, fmt.Errorf("%w: method %#02x", ErrUnsupported, uint8(m))
	}
}

type ncch []byte

func (h ncch) valid() bool {
	return len(h) == headerSize && string(h[magicOffset:magicOffset+len(magicNCCH)]) == magicNCCH
}

func (h ncch) u32(off int) int64 {
	return int64(binary.LittleEndian.Uint32(h[off:]))
}

func (h ncch) unit() int64 {
	return baseMediaUnit << h[ncchFlags+flagUnitSize]
}

func (h ncch) flags() byte {
	return h[ncchFlags+flagBits]
}

func (h ncch) encrypted() bool {
	return h.flags()&bitNoCrypto == 0
}

func (h ncch) method() Method {
	return Method(h[ncchFlags+flagMethod])
}

func (h ncch) exheaderSize() int64 { return h.u32(ncchExheaderSize) }

// exefs returns the offset, size and hashed size of the ExeFS.
func (h ncch) exefs() (int64, int64, int64) {
	u := h.unit()

	return h.u32(ncchExeFSOffset) * u, h.u32(ncchExeFSSize) * u, h.u32(ncchExeFSHashLen) * u
}

// romfs returns the offset, size and hashed size of the RomFS.
func (h ncch) romfs() (int64, int64, int64) {
	u := h.unit()

	return h.u32(ncchRomFSOffset) * u, h.u32(ncchRomFSSize) * u, h.u32(ncchRomFSHashLen) * u
}

// counter returns the initial AES-CTR counter for a region of the
// partition. offset is the region's offset from the start of the partition.
func (h ncch) counter(typ byte, offset int64) [keySize]byte {
	var ctr [keySize]byte

	id := h[ncchPartitionID : ncchPartitionID+8]

	switch binary.LittleEndian.Uint16(h[ncchVersion:]) {
	case 1:
		copy(ctr[:8], id)
		binary.BigEndian.PutUint32(ctr[12:], uint32(offset)) //nolint:gosec
	default:
		for i := range 8 {
			ctr[i] = id[7-i]
		}

		ctr[8] = typ
	}

	return ctr
}

// keys returns the primary and secondary normal keys for the partition when
// encrypted with method and flags[7] set to flags.
func (h ncch) keys(k *Keys, method Method, flags byte) ([keySize]byte, [keySize]byte, error) {
	var zero [keySize]byte

	if flags&bitSeed != 0 {
		return zero, zero, fmt.Errorf("%w: partition needs a seed", ErrUnsupported)
	}

	primary, err := h.primaryKey(k, flags)
	if err != nil || flags&bitFixedKey != 0 {
		return primary, primary, err
	}

	slot, err := method.slot()
	if err != nil {
		return zero, zero, err
	}

	y, err := k.get(slot)
	if err != nil {
		return zero, zero, err
	}

	return primary, scramble(y, [keySize]byte(h[:keySize])), nil
}

// primaryKey returns the primary normal key, which encrypts the extended
// header, the ExeFS header and the icon and banner, for the partition with
// flags[7] set to flags. A seed only changes the secondary key.
func (h ncch) primaryKey(k *Keys, flags byte) ([keySize]byte, error) {
	var zero [keySize]byte

	if flags&bitFixedKey != 0 {
		if binary.LittleEndian.Uint64(h[ncchProgramID:])&programIDSystem != 0 {
			return zero, fmt.Errorf("%w: fixed system key", ErrUnsupported)
		}

		// Non-system titles use an all-zero fixed key.
		return zero, nil
	}

	x, err := k.get(Slot2C)
	if err != nil {
		return zero, err
	}

	return scramble(x, [keySize]byte(h[:keySize])), nil
}

type exefsFile struct {
	name         string
	offset, size int64
	hash         []byte
}

// files lists the files in a plaintext ExeFS header. Offsets are from the
// start of the ExeFS.
func exefsEntries(hdr []byte) []exefsFile {
	files := make([]exefsFile, 0, exefsFiles)

	for i := range exefsFiles {
		e := hdr[i*0x10 : (i+1)*0x10]
		size := int64(binary.LittleEndian.Uint32(e[12:]))

		if size == 0 {
			continue
		}

		hash := exefsHeaderSize - (i+1)*0x20

		files = append(files, exefsFile{
			name:   string(bytes.TrimRight(e[:8], "\x00")),
			offset: exefsHeaderSize + int64(binary.LittleEndian.Uint32(e[8:])),
			size:   size,
			hash:   hdr[hash : hash+0x20],
		})
	}

	return files
}
