package n3dscrypt

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
)

const (
	ciaAlign      = 0x40
	ciaHeaderSize = 0x2020
	ciaMaxContent = 3 // the game, its manual and its Download Play child

	ticketSize     = 0x350
	tmdHeaderSize  = 0x204
	tmdInfoRecords = 64
	tmdInfoSize    = 0x24
	tmdChunkSize   = 0x30
	metaSize       = 0x3ac0
	iconSize       = 0x36c0

	sigOffset = 0x140 // the issuer follows the signature of a ticket or TMD

	// Offsets in the extended header.
	exheaderFlags            = 0x0d
	exheaderDependencies     = 0x40
	ticketContentIndexOffset = 0x2a4

	exheaderSaveSize    = 0x1c0
	exheaderCoreVersion = 0x208
	exheaderHashedSize  = 0x400

	// This flag marks a title as installed to the SD card.
	exheaderSDApplication = 0x02
)

// ticketContentIndex is the start of the content index that ends a ticket,
// allowing every content. The rest of its 0xac bytes are zero.
var ticketContentIndex, _ = hex.DecodeString("" + //nolint:gochecknoglobals
	"00010014000000ac000000140001001400000000000000280000000100000084" +
	"000000840003000000000000ffffffffffffffffffffffffffffffffffffffff" +
	"ffffffffffffffffffffffff")

type content struct {
	index        uint16
	offset, size int64
	head         []byte // replaces the start of the content
	hash         [sha256.Size]byte
}

func (c *content) reader(r io.ReaderAt) io.Reader {
	n := int64(len(c.head))

	return io.MultiReader(bytes.NewReader(c.head), io.NewSectionReader(r, c.offset+n, c.size-n))
}

type cia struct {
	r        io.ReaderAt
	keys     *Keys
	titleID  uint64
	saveSize []byte
	contents []*content
	meta     []byte
}

// WriteCIA writes a CIA built from r, a cartridge image or a single
// executable NCCH partition of size bytes, for installing with a
// homebrew title manager. The CIA holds the game, its manual and its
// Download Play child, but not the system update partitions of a
// cartridge.
//
// The partitions are copied as they are, encrypted or decrypted, except
// that the game's extended header is marked as an SD card title, as for
// any title installed from a CIA, and its hash updated. That needs keys
// only if the partition is encrypted, and then only the KeyX in keyslot
// 0x2C. The ticket and title metadata are not signed, so the console
// needs signature checks patched out to install the CIA.
func WriteCIA(w io.Writer, r io.ReaderAt, size int64, certs *Certs, k *Keys) error {
	c := &cia{r: r, keys: k}

	if err := c.findContents(size); err != nil {
		return err
	}

	if err := c.prepare(); err != nil {
		return err
	}

	buf := make([]byte, bufferSize)

	for _, ct := range c.contents {
		h := sha256.New()
		if _, err := io.CopyBuffer(h, ct.reader(r), buf); err != nil {
			return fmt.Errorf("n3dscrypt: reading ROM: %w", err)
		}

		h.Sum(ct.hash[:0])
	}

	return c.write(w, certs, buf)
}

func (c *cia) readAt(off, n int64) ([]byte, error) {
	b := make([]byte, n)
	if _, err := c.r.ReadAt(b, off); err != nil {
		return nil, fmt.Errorf("n3dscrypt: reading ROM: %w", err)
	}

	return b, nil
}

// findContents lists the partitions to include.
func (c *cia) findContents(size int64) error {
	hdr, err := c.readAt(0, headerSize)
	if err != nil {
		return err
	}

	switch {
	case ncch(hdr).valid():
		c.contents = []*content{{index: 0, offset: 0, size: ncch(hdr).u32(ncchContentSize) * ncch(hdr).unit()}}
	case string(hdr[magicOffset:magicOffset+len(magicNCSD)]) == magicNCSD:
		c.contents = ncsdContents(hdr)
	default:
		return fmt.Errorf("%w: not a cartridge image or NCCH partition", ErrInvalidNCCH)
	}

	for _, ct := range c.contents {
		if ct.size < headerSize || ct.offset > size-ct.size {
			return fmt.Errorf("%w: partition %d out of range", ErrInvalidNCCH, ct.index)
		}
	}

	if len(c.contents) == 0 || c.contents[0].index != 0 {
		return fmt.Errorf("%w: no game partition", ErrInvalidNCCH)
	}

	return nil
}

func ncsdContents(hdr []byte) []*content {
	var contents []*content

	unit := int64(baseMediaUnit) << hdr[ncsdUnitSize]

	for i := range uint16(ciaMaxContent) {
		e := hdr[ncsdPartitions+i*8:]
		if n := int64(binary.LittleEndian.Uint32(e[4:])) * unit; n > 0 {
			contents = append(contents, &content{
				index:  i,
				offset: int64(binary.LittleEndian.Uint32(e)) * unit,
				size:   n,
			})
		}
	}

	return contents
}

// prepare checks every partition, patches the game's extended header and
// collects what the ticket, TMD and meta section need.
func (c *cia) prepare() error {
	for _, ct := range c.contents {
		hdr, err := c.readAt(ct.offset, headerSize)
		if err != nil {
			return err
		}

		if !ncch(hdr).valid() {
			return fmt.Errorf("%w: partition %d", ErrInvalidNCCH, ct.index)
		}

		if ct.index == 0 {
			if err := c.patchGame(ct, hdr); err != nil {
				return err
			}
		}
	}

	return nil
}

func (c *cia) patchGame(ct *content, hdr ncch) error {
	if hdr.exheaderSize() != exheaderHashedSize || ct.size < exheaderOffset+exheaderHashedSize {
		return fmt.Errorf("%w: game partition has no extended header", ErrInvalidNCCH)
	}

	var primary [keySize]byte

	if hdr.encrypted() {
		var err error
		if primary, err = hdr.primaryKey(c.keys, hdr.flags()); err != nil {
			return err
		}
	}

	ex, err := c.readAt(ct.offset+exheaderOffset, exheaderHashedSize)
	if err != nil {
		return err
	}

	plain := bytes.Clone(ex)
	if hdr.encrypted() {
		newStream(primary, hdr.counter(ctrExheader, exheaderOffset), 0).XORKeyStream(plain, plain)
	}

	if sum := sha256.Sum256(plain); !bytes.Equal(sum[:], hdr[ncchExheaderHash:ncchExheaderHash+sha256.Size]) {
		return fmt.Errorf("%w: extended header", ErrHashMismatch)
	}

	// The keystream is unchanged, so flipping a plaintext bit flips the
	// same bit of the ciphertext.
	ex[exheaderFlags] ^= exheaderSDApplication &^ plain[exheaderFlags]
	plain[exheaderFlags] |= exheaderSDApplication

	sum := sha256.Sum256(plain)
	copy(hdr[ncchExheaderHash:], sum[:])

	ct.head = append(bytes.Clone(hdr), ex...)
	c.titleID = binary.LittleEndian.Uint64(hdr[ncchProgramID:])
	c.saveSize = bytes.Clone(plain[exheaderSaveSize : exheaderSaveSize+4])

	icon, err := c.icon(ct, hdr, primary)
	if err != nil || icon == nil {
		return err
	}

	c.meta = make([]byte, metaSize)
	copy(c.meta, plain[exheaderDependencies:exheaderSaveSize])
	copy(c.meta[0x300:], plain[exheaderCoreVersion:exheaderCoreVersion+4])
	copy(c.meta[0x400:], icon)

	return nil
}

// icon returns the game's icon from its ExeFS, or nil if it has none.
func (c *cia) icon(ct *content, hdr ncch, primary [keySize]byte) ([]byte, error) {
	offset, size, _ := hdr.exefs()
	if size < exefsHeaderSize || offset > ct.size-size {
		return nil, nil
	}

	exefs, err := c.readAt(ct.offset+offset, exefsHeaderSize)
	if err != nil {
		return nil, err
	}

	if hdr.encrypted() {
		newStream(primary, hdr.counter(ctrExeFS, offset), 0).XORKeyStream(exefs, exefs)
	}

	for _, f := range exefsEntries(exefs) {
		if f.name == "icon" {
			return c.exefsFile(ct, hdr, primary, offset, size, f)
		}
	}

	return nil, nil
}

// exefsFile returns the plaintext of a file in the ExeFS at offset, which
// is size bytes, after checking its hash. It assumes the file uses the
// primary key.
func (c *cia) exefsFile(ct *content, hdr ncch, primary [keySize]byte, offset, size int64, f exefsFile) ([]byte, error) {
	if f.offset+f.size > size {
		return nil, fmt.Errorf("%w: ExeFS file %q out of range", ErrInvalidNCCH, f.name)
	}

	b, err := c.readAt(ct.offset+offset+f.offset, f.size)
	if err != nil {
		return nil, err
	}

	if hdr.encrypted() {
		newStream(primary, hdr.counter(ctrExeFS, offset), f.offset).XORKeyStream(b, b)
	}

	if sum := sha256.Sum256(b); !bytes.Equal(sum[:], f.hash) {
		return nil, fmt.Errorf("%w: ExeFS %s", ErrHashMismatch, f.name)
	}

	return b[:min(len(b), iconSize)], nil
}

func align(n int64) int64 { return (n + ciaAlign - 1) / ciaAlign * ciaAlign }

// writeSection writes b padded to the CIA alignment.
func writeSection(w io.Writer, b []byte) error {
	b = append(b, make([]byte, align(int64(len(b)))-int64(len(b)))...)

	if _, err := w.Write(b); err != nil {
		return fmt.Errorf("n3dscrypt: writing CIA: %w", err)
	}

	return nil
}

func (c *cia) write(w io.Writer, certs *Certs, buf []byte) error {
	chain := certs.chain()
	ticket := c.ticket(certs)
	tmd := c.tmd(certs)

	var total int64
	for _, ct := range c.contents {
		total += ct.size
	}

	hdr := make([]byte, ciaHeaderSize)
	binary.LittleEndian.PutUint32(hdr, ciaHeaderSize)
	binary.LittleEndian.PutUint32(hdr[0x08:], uint32(len(chain)))  //nolint:gosec
	binary.LittleEndian.PutUint32(hdr[0x0c:], uint32(len(ticket))) //nolint:gosec
	binary.LittleEndian.PutUint32(hdr[0x10:], uint32(len(tmd)))    //nolint:gosec
	binary.LittleEndian.PutUint32(hdr[0x14:], uint32(len(c.meta))) //nolint:gosec
	binary.LittleEndian.PutUint64(hdr[0x18:], uint64(total))

	for _, ct := range c.contents {
		hdr[0x20+ct.index/8] |= 0x80 >> (ct.index % 8)
	}

	for _, b := range [][]byte{hdr, chain, ticket, tmd} {
		if err := writeSection(w, b); err != nil {
			return err
		}
	}

	for _, ct := range c.contents {
		if _, err := io.CopyBuffer(w, ct.reader(c.r), buf); err != nil {
			return fmt.Errorf("n3dscrypt: copying partition %d: %w", ct.index, err)
		}
	}

	// The content is padded as one section.
	if _, err := w.Write(make([]byte, align(total)-total)); err != nil {
		return fmt.Errorf("n3dscrypt: writing CIA: %w", err)
	}

	if c.meta == nil {
		return nil
	}

	return writeSection(w, c.meta)
}

// signedHeader returns a ticket or TMD of size bytes with an empty
// RSA-2048 signature and the issuer filled in.
func signedHeader(size int, issuer *cert) []byte {
	b := make([]byte, size)
	binary.BigEndian.PutUint32(b, sigRSA2048SHA256)
	copy(b[sigOffset:sigOffset+nameSize], issuer.fullName())

	return b
}

func (c *cia) ticket(certs *Certs) []byte {
	t := signedHeader(ticketSize, certs.xs)
	t[0x1bc] = 1 // format version
	binary.BigEndian.PutUint64(t[0x1dc:], c.titleID)
	t[0x221] = 1 // audit
	copy(t[ticketContentIndexOffset:], ticketContentIndex)

	return t
}

func (c *cia) tmd(certs *Certs) []byte {
	n := len(c.contents)
	t := signedHeader(tmdHeaderSize+tmdInfoRecords*tmdInfoSize+n*tmdChunkSize, certs.cp)
	t[0x180] = 1 // format version
	binary.BigEndian.PutUint64(t[0x18c:], c.titleID)
	binary.BigEndian.PutUint32(t[0x194:], 0x40)      // title type: CTR
	copy(t[0x19a:], c.saveSize)                      // little-endian, like the exheader
	binary.BigEndian.PutUint16(t[0x1de:], uint16(n)) //nolint:gosec

	chunks := t[tmdHeaderSize+tmdInfoRecords*tmdInfoSize:]
	for i, ct := range c.contents {
		r := chunks[i*tmdChunkSize:]
		binary.BigEndian.PutUint32(r, uint32(ct.index)) // content ID
		binary.BigEndian.PutUint16(r[4:], ct.index)
		binary.BigEndian.PutUint64(r[8:], uint64(ct.size)) //nolint:gosec
		copy(r[0x10:], ct.hash[:])
	}

	// One content info record covers every chunk record.
	info := t[tmdHeaderSize : tmdHeaderSize+tmdInfoRecords*tmdInfoSize]
	binary.BigEndian.PutUint16(info[2:], uint16(n)) //nolint:gosec

	sum := sha256.Sum256(chunks)
	copy(info[4:], sum[:])

	sum = sha256.Sum256(info)
	copy(t[0x1e4:], sum[:])

	return t
}
