package n3dscrypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"math/rand/v2"
	"slices"
)

const testUnit = baseMediaUnit

type testPart struct {
	method  Method
	version uint16
	exefs   bool
	romfs   bool
	fixed   bool
	slot    int // NCSD partition index, if not the next one
}

type testImage struct {
	decrypted, encrypted []byte
}

func roundUp(n, m int) int { return (n + m - 1) / m * m }

func fill(rng *rand.Rand, b []byte) {
	for i := range b {
		b[i] = byte(rng.UintN(256)) //nolint:gosec
	}
}

// xorCTR applies AES-CTR to b, as if b started off bytes into a region
// whose counter starts at ctr. It counts with math/big to stay independent
// of newStream.
func xorCTR(b []byte, key, ctr [keySize]byte, off int) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic(err)
	}

	n := new(big.Int).SetBytes(ctr[:])
	n.Add(n, big.NewInt(int64(off/aes.BlockSize)))
	n.Mod(n, new(big.Int).Lsh(big.NewInt(1), 128))

	var iv [aes.BlockSize]byte

	n.FillBytes(iv[:])

	stream := cipher.NewCTR(block, iv[:])

	skip := make([]byte, off%aes.BlockSize)
	stream.XORKeyStream(skip, skip)
	stream.XORKeyStream(b, b)
}

func testCounter(id []byte, version uint16, typ byte, offset int) [keySize]byte {
	var ctr [keySize]byte

	if version == 1 {
		copy(ctr[:], id)
		binary.BigEndian.PutUint32(ctr[12:], uint32(offset)) //nolint:gosec

		return ctr
	}

	for i := range 8 {
		ctr[i] = id[7-i]
	}

	ctr[8] = typ

	return ctr
}

// buildNCCH returns a decrypted partition and its encrypted form.
//
//nolint:funlen
func buildNCCH(rng *rand.Rand, keys *Keys, p testPart) testImage {
	type file struct {
		name string
		size int
	}

	files := []file{{".code", 0x1234}, {"banner", 0x300}, {"icon", 0x36c0}}

	b := make([]byte, headerSize, 0x10000)
	fill(rng, b[:0x100])
	copy(b[magicOffset:], magicNCCH)
	fill(rng, b[ncchPartitionID:ncchPartitionID+8])
	binary.LittleEndian.PutUint16(b[ncchVersion:], p.version)
	binary.LittleEndian.PutUint64(b[ncchProgramID:], 0x0004000000123400)

	var exefsOff, exefsSize, romfsOff, romfsSize int

	if p.exefs {
		exh := make([]byte, exheaderCryptSize)
		fill(rng, exh)
		b = append(b, exh...)

		sum := sha256.Sum256(exh[:0x400])
		copy(b[ncchExheaderHash:], sum[:])
		binary.LittleEndian.PutUint32(b[ncchExheaderSize:], 0x400)

		exefsOff = len(b)
		hdr := make([]byte, exefsHeaderSize)
		data := []byte{}

		for i, f := range files {
			content := make([]byte, f.size)
			fill(rng, content)

			e := hdr[i*0x10:]
			copy(e, f.name)
			binary.LittleEndian.PutUint32(e[8:], uint32(len(data))) //nolint:gosec
			binary.LittleEndian.PutUint32(e[12:], uint32(f.size))   //nolint:gosec

			sum := sha256.Sum256(content)
			copy(hdr[exefsHeaderSize-(i+1)*0x20:], sum[:])

			data = append(data, content...)
			data = append(data, make([]byte, roundUp(f.size, testUnit)-f.size)...)
		}

		b = append(b, hdr...)
		b = append(b, data...)
		exefsSize = len(b) - exefsOff

		sum = sha256.Sum256(hdr)
		copy(b[ncchExeFSHash:], sum[:])
		binary.LittleEndian.PutUint32(b[ncchExeFSOffset:], uint32(exefsOff/testUnit)) //nolint:gosec
		binary.LittleEndian.PutUint32(b[ncchExeFSSize:], uint32(exefsSize/testUnit))  //nolint:gosec
		binary.LittleEndian.PutUint32(b[ncchExeFSHashLen:], 1)
	}

	if p.romfs {
		b = append(b, make([]byte, roundUp(len(b), 0x1000)-len(b))...)
		romfsOff, romfsSize = len(b), 0x4000

		romfs := make([]byte, romfsSize)
		fill(rng, romfs)
		b = append(b, romfs...)

		sum := sha256.Sum256(romfs[:testUnit])
		copy(b[ncchRomFSHash:], sum[:])
		binary.LittleEndian.PutUint32(b[ncchRomFSOffset:], uint32(romfsOff/testUnit)) //nolint:gosec
		binary.LittleEndian.PutUint32(b[ncchRomFSSize:], uint32(romfsSize/testUnit))
		binary.LittleEndian.PutUint32(b[ncchRomFSHashLen:], 1)
	}

	binary.LittleEndian.PutUint32(b[ncchContentSize:], uint32(len(b)/testUnit)) //nolint:gosec

	dec := slices.Clone(b)
	dec[ncchFlags+flagBits] = bitNoCrypto

	enc := b
	enc[ncchFlags+flagMethod] = byte(p.method)

	var primary, secondary [keySize]byte

	if p.fixed {
		enc[ncchFlags+flagBits] = bitFixedKey
	} else {
		keyY := [keySize]byte(enc[:keySize])
		slot, _ := p.method.slot()
		x, _ := keys.get(Slot2C)
		primary = scramble(x, keyY)
		x, _ = keys.get(slot)
		secondary = scramble(x, keyY)
	}

	id := enc[ncchPartitionID : ncchPartitionID+8]

	if p.exefs {
		xorCTR(enc[exheaderOffset:exheaderOffset+exheaderCryptSize], primary,
			testCounter(id, p.version, ctrExheader, exheaderOffset), 0)

		ctr := testCounter(id, p.version, ctrExeFS, exefsOff)
		xorCTR(enc[exefsOff:exefsOff+exefsHeaderSize], primary, ctr, 0)

		off := exefsHeaderSize

		for _, f := range files {
			// .code uses the secondary key for exactly its size; its
			// padding, icon and banner use the primary key.
			n, code := roundUp(f.size, testUnit), 0

			if f.name == ".code" {
				code = f.size
				xorCTR(enc[exefsOff+off:exefsOff+off+code], secondary, ctr, off)
			}

			xorCTR(enc[exefsOff+off+code:exefsOff+off+n], primary, ctr, off+code)
			off += n
		}
	}

	if p.romfs {
		xorCTR(enc[romfsOff:romfsOff+romfsSize], secondary, testCounter(id, p.version, ctrRomFS, romfsOff), 0)
	}

	return testImage{decrypted: dec, encrypted: enc}
}

// buildNCSD wraps partitions in an NCSD container with a gap before the
// first partition and padding after the last, like a cartridge dump.
func buildNCSD(rng *rand.Rand, keys *Keys, parts ...testPart) testImage {
	hdr := make([]byte, 0x4000)
	fill(rng, hdr)
	copy(hdr[magicOffset:], magicNCSD)
	hdr[ncsdUnitSize] = 0

	for i := range ncsdMaxParts {
		binary.LittleEndian.PutUint64(hdr[ncsdPartitions+i*8:], 0)
	}

	dec, enc := slices.Clone(hdr), hdr

	for i, p := range parts {
		img := buildNCCH(rng, keys, p)

		if p.slot != 0 {
			i = p.slot
		}

		e := dec[ncsdPartitions+i*8:]
		binary.LittleEndian.PutUint32(e, uint32(len(dec)/testUnit))               //nolint:gosec
		binary.LittleEndian.PutUint32(e[4:], uint32(len(img.decrypted)/testUnit)) //nolint:gosec
		copy(enc[ncsdPartitions+i*8:], e[:8])

		if i == 0 {
			// Both forms keep a copy of the encrypted header.
			copy(dec[ncsdCardCopy:], img.encrypted[magicOffset:headerSize])
			copy(enc[ncsdCardCopy:], img.encrypted[magicOffset:headerSize])
		}

		dec = append(dec, img.decrypted...)
		enc = append(enc, img.encrypted...)
	}

	pad := slices.Repeat([]byte{0xff}, 0x1000)

	return testImage{decrypted: append(dec, pad...), encrypted: append(enc, pad...)}
}

func testKeys(rng *rand.Rand) *Keys {
	k := NewKeys()

	for _, s := range []Slot{Slot2C, Slot25, Slot18, Slot1B} {
		x := make([]byte, keySize)
		fill(rng, x)

		if err := k.SetKeyX(s, x); err != nil {
			panic(err)
		}
	}

	return k
}
