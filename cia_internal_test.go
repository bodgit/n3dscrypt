package n3dscrypt

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errCIA = errors.New("bad CIA")

// readSection reads n bytes at off from r.
func readSection(r io.ReaderAt, off, n int64) ([]byte, error) {
	b := make([]byte, n)
	if _, err := r.ReadAt(b, off); err != nil {
		return nil, fmt.Errorf("reading %#x bytes at %#x: %w", n, off, err)
	}

	return b, nil
}

// plaintextPrefix decrypts the partition in r, which checks every hash in
// it, and returns its first n bytes.
func plaintextPrefix(r io.Reader, k *Keys, n int64) ([]byte, error) {
	dr, err := NewDecryptReader(r, k)
	if err != nil {
		return nil, err
	}

	prefix := make([]byte, n)
	if _, err := io.ReadFull(dr, prefix); err != nil {
		return nil, fmt.Errorf("decrypting: %w", err)
	}

	if _, err := io.Copy(io.Discard, dr); err != nil {
		return nil, fmt.Errorf("decrypting: %w", err)
	}

	return prefix, nil
}

type ciaLayout struct {
	chain, ticket, tmd, meta []byte
	bitmap                   []byte
	content, contentSize     int64
}

func readCIALayout(cia io.ReaderAt, size int64) (*ciaLayout, error) {
	hdr, err := readSection(cia, 0, ciaHeaderSize)
	if err != nil {
		return nil, err
	}

	if binary.LittleEndian.Uint32(hdr) != ciaHeaderSize || binary.LittleEndian.Uint32(hdr[4:]) != 0 {
		return nil, fmt.Errorf("%w: header size, type or version", errCIA)
	}

	l := &ciaLayout{bitmap: hdr[0x20:], contentSize: int64(binary.LittleEndian.Uint64(hdr[0x18:]))} //nolint:gosec
	off := align(ciaHeaderSize)

	for i, p := range []*[]byte{&l.chain, &l.ticket, &l.tmd} {
		n := int64(binary.LittleEndian.Uint32(hdr[0x08+i*4:]))
		if *p, err = readSection(cia, off, n); err != nil {
			return nil, err
		}

		off += align(n)
	}

	l.content = off
	off += align(l.contentSize)

	if n := int64(binary.LittleEndian.Uint32(hdr[0x14:])); n > 0 {
		if l.meta, err = readSection(cia, off, n); err != nil {
			return nil, err
		}

		off += align(n)
	}

	if off != size {
		return nil, fmt.Errorf("%w: size %#x, want %#x", errCIA, size, off)
	}

	return l, nil
}

func checkSigned(b []byte, issuer *cert) error {
	if binary.BigEndian.Uint32(b) != sigRSA2048SHA256 || cString(b[sigOffset:sigOffset+nameSize]) != issuer.fullName() {
		return fmt.Errorf("%w: signature type or issuer", errCIA)
	}

	return nil
}

// checkCertChain checks the chain is CA, XS, CP and returns them.
func checkCertChain(chain []byte) (*Certs, error) {
	all, err := parseCerts(chain)
	if err != nil {
		return nil, err
	}

	certs, err := chooseCerts(all)
	if err != nil {
		return nil, err
	}

	if len(all) != 3 || all[0] != certs.ca || all[1] != certs.xs || all[2] != certs.cp {
		return nil, fmt.Errorf("%w: certificate chain order", errCIA)
	}

	return certs, nil
}

// checkTMD checks the TMD and returns its content chunk records.
// checkTicket checks the ticket's size, title ID, version and audit fields,
// and that its content index starts straight after the 0x164 bytes of ticket
// data, runs to the end of the ticket and allows contents 0 to 255.
func checkTicket(t []byte, titleID uint64) error {
	const index = sigOffset + 0x164

	if len(t) != ticketSize || binary.BigEndian.Uint64(t[0x1dc:]) != titleID {
		return fmt.Errorf("%w: ticket size or title ID", errCIA)
	}

	if t[0x1bc] != 1 || t[0x221] != 1 ||
		binary.BigEndian.Uint32(t[index:]) != 0x00010014 ||
		binary.BigEndian.Uint32(t[index+4:]) != uint32(len(t)-index) || //nolint:gosec
		!bytes.Equal(t[index+0x2c:index+0x4c], bytes.Repeat([]byte{0xff}, 0x20)) ||
		!bytes.Equal(t[index+0x4c:], make([]byte, len(t)-index-0x4c)) {
		return fmt.Errorf("%w: ticket fields or content index", errCIA)
	}

	return nil
}

func checkTMD(tmd []byte, cp *cert, titleID uint64) ([]byte, error) {
	if err := checkSigned(tmd, cp); err != nil {
		return nil, err
	}

	n := int(binary.BigEndian.Uint16(tmd[0x1de:]))
	if len(tmd) != tmdHeaderSize+tmdInfoRecords*tmdInfoSize+n*tmdChunkSize || n == 0 {
		return nil, fmt.Errorf("%w: TMD size", errCIA)
	}

	if tmd[0x180] != 1 || binary.BigEndian.Uint64(tmd[0x18c:]) != titleID || binary.BigEndian.Uint32(tmd[0x194:]) != 0x40 {
		return nil, fmt.Errorf("%w: TMD version, title ID or type", errCIA)
	}

	chunks := tmd[tmdHeaderSize+tmdInfoRecords*tmdInfoSize:]

	return chunks, checkContentInfo(tmd, chunks, n)
}

// checkContentInfo checks the TMD's content info records, where one
// record covers every chunk record.
func checkContentInfo(tmd, chunks []byte, n int) error {
	info := tmd[tmdHeaderSize : tmdHeaderSize+tmdInfoRecords*tmdInfoSize]

	if sum := sha256.Sum256(info); !bytes.Equal(tmd[0x1e4:0x204], sum[:]) {
		return fmt.Errorf("%w: TMD content info hash", errCIA)
	}

	sum := sha256.Sum256(chunks)
	if binary.BigEndian.Uint32(info) != uint32(n) || !bytes.Equal(info[4:0x24], sum[:]) || //nolint:gosec
		slices.ContainsFunc(info[0x24:], func(b byte) bool { return b != 0 }) {
		return fmt.Errorf("%w: TMD content info", errCIA)
	}

	return nil
}

// compareContent checks that the content at off in cia matches the
// partition at srcOff in src, apart from the game's extended header hash
// and SD application flag, and returns its SHA-256.
func compareContent(cia, src io.ReaderAt, off, srcOff, size int64, game bool) ([]byte, error) {
	h := sha256.New()
	a, b := make([]byte, bufferSize), make([]byte, bufferSize)

	for pos := int64(0); pos < size; pos += bufferSize {
		n := min(bufferSize, size-pos)
		if _, err := cia.ReadAt(a[:n], off+pos); err != nil {
			return nil, fmt.Errorf("reading CIA: %w", err)
		}

		if _, err := src.ReadAt(b[:n], srcOff+pos); err != nil {
			return nil, fmt.Errorf("reading ROM: %w", err)
		}

		h.Write(a[:n])

		if pos == 0 && game {
			copy(b[ncchExheaderHash:ncchExheaderHash+sha256.Size], a[ncchExheaderHash:])
			b[exheaderOffset+exheaderFlags] = a[exheaderOffset+exheaderFlags]
		}

		if !bytes.Equal(a[:n], b[:n]) {
			return nil, fmt.Errorf("%w: content differs from partition near %#x", errCIA, pos)
		}
	}

	return h.Sum(nil), nil
}

type part struct{ offset, size int64 }

// expectedParts returns the partitions of src that a CIA should hold: the
// game, manual and Download Play child.
func expectedParts(src io.ReaderAt, srcSize int64) (map[uint16]part, error) {
	hdr, err := readSection(src, 0, headerSize)
	if err != nil {
		return nil, err
	}

	if ncch(hdr).valid() {
		return map[uint16]part{0: {0, srcSize}}, nil
	}

	parts := map[uint16]part{}

	for i := range uint16(3) {
		e := hdr[ncsdPartitions+i*8:]
		if n := int64(binary.LittleEndian.Uint32(e[4:])) * testUnit; n > 0 {
			parts[i] = part{int64(binary.LittleEndian.Uint32(e)) * testUnit, n}
		}
	}

	return parts, nil
}

// validRecord reports whether the content chunk record r describes p as
// an unencrypted content with the index as its ID, and the CIA header's
// bitmap includes it.
func validRecord(r []byte, index uint16, p part, bitmap []byte) bool {
	return binary.BigEndian.Uint32(r) == uint32(index) && binary.BigEndian.Uint16(r[6:]) == 0 &&
		int64(binary.BigEndian.Uint64(r[8:])) == p.size && bitmap[index/8]&(0x80>>(index%8)) != 0 //nolint:gosec
}

func checkContents(l *ciaLayout, cia, src io.ReaderAt, chunks []byte, parts map[uint16]part) error {
	if len(chunks)/tmdChunkSize != len(parts) {
		return fmt.Errorf("%w: %d contents, want %d", errCIA, len(chunks)/tmdChunkSize, len(parts))
	}

	off := l.content

	for i := range len(parts) {
		r := chunks[i*tmdChunkSize:]
		index := binary.BigEndian.Uint16(r[4:])

		p, ok := parts[index]
		if !ok || !validRecord(r, index, p, l.bitmap) {
			return fmt.Errorf("%w: content record %d", errCIA, i)
		}

		sum, err := compareContent(cia, src, off, p.offset, p.size, index == 0)
		if err != nil {
			return err
		}

		if !bytes.Equal(sum, r[0x10:0x30]) {
			return fmt.Errorf("%w: content %d hash", errCIA, index)
		}

		off += p.size
	}

	if off-l.content != l.contentSize {
		return fmt.Errorf("%w: content size", errCIA)
	}

	return nil
}

// checkGame checks the game's extended header and the meta section made
// from it. Decrypting checks every hash, including the new extended header
// hash, which is checked again here in case the game is decrypted.
func checkGame(l *ciaLayout, cia, src io.ReaderAt, game ncch, p part, k *Keys) error {
	n := int64(exheaderOffset + exheaderHashedSize)
	exefsOffset, exefsSize, _ := game.exefs()

	if exefsSize > 0 {
		n = max(n, exefsOffset+exefsSize)
	}

	want, err := plaintextPrefix(io.NewSectionReader(src, p.offset, p.size), k, n)
	if err != nil {
		return err
	}

	got, err := plaintextPrefix(io.NewSectionReader(cia, l.content, p.size), k, n)
	if err != nil {
		return err
	}

	exheader := got[exheaderOffset : exheaderOffset+exheaderHashedSize]
	if sum := sha256.Sum256(exheader); !bytes.Equal(sum[:], got[ncchExheaderHash:ncchExheaderHash+sha256.Size]) {
		return fmt.Errorf("%w: extended header hash", errCIA)
	}

	original := want[exheaderOffset : exheaderOffset+exheaderHashedSize]
	original[exheaderFlags] |= exheaderSDApplication

	if !bytes.Equal(exheader, original) {
		return fmt.Errorf("%w: extended header", errCIA)
	}

	var icon []byte

	if exefsSize > 0 {
		icon = findIcon(want[exefsOffset : exefsOffset+exefsSize])
	}

	return checkMeta(l.meta, original, icon)
}

// findIcon returns the icon in the plaintext ExeFS, or nil.
func findIcon(exefs []byte) []byte {
	for _, f := range exefsEntries(exefs[:exefsHeaderSize]) {
		if f.name == "icon" {
			return exefs[f.offset : f.offset+f.size]
		}
	}

	return nil
}

// checkMeta checks the meta section made from the plaintext extended
// header and icon. There is none without an icon.
func checkMeta(meta, exheader, icon []byte) error {
	if icon == nil && meta == nil {
		return nil
	}

	if icon == nil || len(meta) != metaSize ||
		!bytes.Equal(meta[:0x180], exheader[exheaderDependencies:exheaderSaveSize]) ||
		!bytes.Equal(meta[0x300:0x304], exheader[exheaderCoreVersion:exheaderCoreVersion+4]) ||
		!bytes.Equal(meta[0x400:0x400+len(icon)], icon) {
		return fmt.Errorf("%w: meta", errCIA)
	}

	return nil
}

// CheckCIA checks that the CIA in cia was built correctly from the ROM in
// src, using only the converter and the file formats. It is exported for
// the No-Intro tests.
func CheckCIA(cia io.ReaderAt, ciaSize int64, src io.ReaderAt, srcSize int64, k *Keys) error {
	l, err := readCIALayout(cia, ciaSize)
	if err != nil {
		return err
	}

	certs, err := checkCertChain(l.chain)
	if err != nil {
		return err
	}

	parts, err := expectedParts(src, srcSize)
	if err != nil {
		return err
	}

	game, err := readSection(src, parts[0].offset, headerSize)
	if err != nil {
		return err
	}

	titleID := binary.LittleEndian.Uint64(game[ncchProgramID:])

	if err := checkSigned(l.ticket, certs.xs); err != nil {
		return err
	}

	if err := checkTicket(l.ticket, titleID); err != nil {
		return err
	}

	chunks, err := checkTMD(l.tmd, certs.cp, titleID)
	if err != nil {
		return err
	}

	if err := checkContents(l, cia, src, chunks, parts); err != nil {
		return err
	}

	return checkGame(l, cia, src, game, parts[0], k)
}

// makeCert returns a certificate with an RSA-2048 public key, signed by
// signer if not nil.
func makeCert(rng *mrand.Rand, sigType uint32, issuer, name string, pub *rsa.PublicKey, signer *rsa.PrivateKey) []byte {
	_, sigSize, _ := signatureSize(sigType)
	keySize, _ := publicKeySize(keyRSA2048)
	b := make([]byte, sigSize+nameSize+4+nameSize+4+keySize)

	binary.BigEndian.PutUint32(b, sigType)
	fill(rng, b[4:sigSize])
	copy(b[sigSize:], issuer)
	binary.BigEndian.PutUint32(b[sigSize+nameSize:], keyRSA2048)
	copy(b[sigSize+nameSize+4:], name)
	key := b[sigSize+nameSize+4+nameSize+4:]
	pub.N.FillBytes(key[:0x100])
	binary.BigEndian.PutUint32(key[0x100:], uint32(pub.E)) //nolint:gosec

	if signer != nil {
		sum := sha256.Sum256(b[sigSize:])

		sig, err := rsa.SignPKCS1v15(nil, signer, crypto.SHA256, sum[:])
		if err != nil {
			panic(err)
		}

		copy(b[4:], sig)
	}

	return b
}

type testCertSet struct {
	ca, xs, cp []byte
}

func makeTestCerts(t *testing.T, rng *mrand.Rand) testCertSet {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048) //nolint:mnd
	require.NoError(t, err)

	// Only the CA's key is used, so the others can share it.
	return testCertSet{
		ca: makeCert(rng, sigRSA4096SHA256, rootName, "CA00000003", &key.PublicKey, nil),
		xs: makeCert(rng, sigRSA2048SHA256, "Root-CA00000003", "XS0000000c", &key.PublicKey, key),
		cp: makeCert(rng, sigRSA2048SHA256, "Root-CA00000003", "CP0000000b", &key.PublicKey, key),
	}
}

type testDB struct {
	active   byte // which partition table is active
	selector byte // which copy of DPFS level 1 is current
	external bool // keep IVFC level 4 outside the DPFS tree
	spare    int  // unused blocks at the end of the file
	magic    string
}

const testBlock = 0x200

// hashBlocks returns the hashes of the blocks of data, with an all-zero
// hash for blocks after used.
func hashBlocks(data []byte, used int) []byte {
	out := make([]byte, 0, len(data)/testBlock*sha256.Size)

	for i := 0; i < len(data); i += testBlock {
		block := make([]byte, testBlock)
		copy(block, data[i:])

		sum := sha256.Sum256(block)
		if i/testBlock >= used {
			sum = [sha256.Size]byte{}
		}

		out = append(out, sum[:]...)
	}

	return out
}

func blocks(n int) int { return (n + testBlock - 1) / testBlock }

func putLevel(b []byte, off, size uint64, blockLog uint32) {
	binary.LittleEndian.PutUint64(b, off)
	binary.LittleEndian.PutUint64(b[8:], size)
	binary.LittleEndian.PutUint32(b[16:], blockLog)
}

type testIVFC struct {
	levels  [][]byte
	offsets []int
	master  []byte
	tree    []byte // the levels kept in the DPFS tree
}

// buildIVFC returns an IVFC tree for file, where each level hashes the
// blocks of the next.
func buildIVFC(rng *mrand.Rand, file []byte, o testDB) testIVFC {
	l4 := make([]byte, (blocks(len(file))+o.spare)*testBlock)
	fill(rng, l4)
	copy(l4, file)
	clear(l4[len(file) : blocks(len(file))*testBlock])

	// A block is in use if it holds data, or a hash of a block in use.
	used4 := blocks(len(file))
	used3 := blocks(used4 * sha256.Size)
	used2 := blocks(used3 * sha256.Size)
	l3 := hashBlocks(l4, used4)
	l2 := hashBlocks(l3, used3)
	l1 := hashBlocks(l2, used2)

	iv := testIVFC{
		levels:  [][]byte{l1, l2, l3, l4},
		offsets: make([]int, ivfcLevels),
		master:  hashBlocks(l1, blocks(used2*sha256.Size)),
	}

	pad := func() { iv.tree = append(iv.tree, make([]byte, blocks(len(iv.tree))*testBlock-len(iv.tree))...) }

	for i, l := range iv.levels {
		if i == ivfcLevels-1 {
			if pad(); o.external {
				break
			}
		}

		iv.offsets[i] = len(iv.tree)
		iv.tree = append(iv.tree, l...)
	}

	pad()

	return iv
}

const (
	testL2Size   = 0x80
	testL3Offset = 0x200
)

// buildDPFS returns a DPFS partition holding tree, with two copies of each
// level and the current copy chosen at random: for each block of level 3
// by the bitmap in level 2, and for level 2 by the bitmap in level 1.
func buildDPFS(rng *mrand.Rand, tree []byte, selector byte) []byte {
	part := make([]byte, testL3Offset+2*len(tree))
	fill(rng, part)

	l2bits := make([]byte, testL2Size)

	for i := range blocks(len(tree)) {
		c := rng.IntN(2)
		if c == 1 {
			l2bits[i/32*4+3-i%32/8] |= 0x80 >> (i % 8)
		}

		copy(part[testL3Offset+c*len(tree)+i*testBlock:], tree[i*testBlock:(i+1)*testBlock])
	}

	c := rng.IntN(2)
	copy(part[8+c*testL2Size:], l2bits)
	binary.LittleEndian.PutUint32(part[4*int(selector&1):], uint32(c)<<31) //nolint:gosec

	return part
}

// difiTable returns the partition table for iv, held in a partition of
// size bytes.
func difiTable(iv testIVFC, o testDB, size int) []byte {
	table := make([]byte, 0x12c)
	copy(table, "DIFI")
	binary.LittleEndian.PutUint32(table[4:], 0x10000)
	binary.LittleEndian.PutUint64(table[0x08:], 0x44)
	binary.LittleEndian.PutUint64(table[0x10:], ivfcSize)
	binary.LittleEndian.PutUint64(table[0x18:], 0xbc)
	binary.LittleEndian.PutUint64(table[0x20:], dpfsSize)
	binary.LittleEndian.PutUint64(table[0x28:], 0x10c)
	binary.LittleEndian.PutUint64(table[0x30:], uint64(len(iv.master)))
	table[0x39] = o.selector

	if o.external {
		table[0x38] = 1
		binary.LittleEndian.PutUint64(table[0x3c:], uint64(size-len(iv.levels[ivfcLevels-1]))) //nolint:gosec
	}

	ivfc := table[0x44:]
	copy(ivfc, "IVFC")
	binary.LittleEndian.PutUint32(ivfc[4:], 0x20000)
	binary.LittleEndian.PutUint64(ivfc[8:], uint64(len(iv.master)))

	for i, l := range iv.levels {
		putLevel(ivfc[0x10+i*levelDescriptor:], uint64(iv.offsets[i]), uint64(len(l)), 9) //nolint:gosec
	}

	binary.LittleEndian.PutUint64(ivfc[0x70:], ivfcSize)

	dpfs := table[0xbc:]
	copy(dpfs, "DPFS")
	binary.LittleEndian.PutUint32(dpfs[4:], 0x10000)
	putLevel(dpfs[0x08:], 0, 4, 0)
	putLevel(dpfs[0x20:], 8, testL2Size, 7)
	putLevel(dpfs[0x38:], testL3Offset, uint64(len(iv.tree)), 9)
	copy(table[0x10c:], iv.master)

	return table
}

// buildCertsDB returns a certs.db holding certs.
func buildCertsDB(rng *mrand.Rand, certs []byte, o testDB) []byte {
	if o.magic == "" {
		o.magic = "CERT"
	}

	file := make([]byte, 0x10, 0x10+len(certs))
	copy(file, o.magic)
	binary.LittleEndian.PutUint32(file[8:], uint32(len(certs))) //nolint:gosec
	file = append(file, certs...)

	iv := buildIVFC(rng, file, o)

	part := buildDPFS(rng, iv.tree, o.selector)
	if o.external {
		part = slices.Concat(part, iv.levels[ivfcLevels-1])
	}

	table := difiTable(iv, o, len(part))

	// The DIFF container, with the inactive table damaged.
	const secondary, primary, partOffset = 0x200, 0x330, 0x600

	db := make([]byte, partOffset, partOffset+len(part))
	fill(rng, db)

	hdr := db[diffHeader:]
	copy(hdr, "DIFF")
	binary.LittleEndian.PutUint32(hdr[4:], 0x30000)
	binary.LittleEndian.PutUint64(hdr[0x08:], secondary)
	binary.LittleEndian.PutUint64(hdr[0x10:], primary)
	binary.LittleEndian.PutUint64(hdr[0x18:], uint64(len(table)))
	binary.LittleEndian.PutUint64(hdr[0x20:], partOffset)
	binary.LittleEndian.PutUint64(hdr[0x28:], uint64(len(part)))
	clear(hdr[0x30:0x34])
	hdr[0x30] = o.active

	active, inactive := primary, secondary
	if o.active != 0 {
		active, inactive = secondary, primary
	}

	copy(db[active:], table)
	copy(db[inactive:], table)
	db[inactive+0x39] ^= 1

	sum := sha256.Sum256(table)
	copy(hdr[0x34:], sum[:])

	return append(db, part...)
}

func TestCertsDB(t *testing.T) {
	t.Parallel()

	rng := mrand.New(mrand.NewPCG(1, 2)) //nolint:gosec
	tc := makeTestCerts(t, rng)
	stored := slices.Concat(tc.ca, tc.cp, tc.xs) // certs.db's order
	want := slices.Concat(tc.ca, tc.xs, tc.cp)

	for _, o := range []testDB{
		{},
		{active: 1, selector: 1},
		{selector: 1, spare: 20},
		{active: 1, external: true, spare: 3},
	} {
		for range 5 {
			certs, err := ReadCertsDB(bytes.NewReader(buildCertsDB(rng, stored, o)))
			require.NoError(t, err, "%+v", o)
			assert.Equal(t, want, certs.chain())
		}
	}
}

//nolint:funlen
func TestCertsDBErrors(t *testing.T) {
	t.Parallel()

	rng := mrand.New(mrand.NewPCG(3, 4)) //nolint:gosec
	tc := makeTestCerts(t, rng)
	certs := slices.Concat(tc.ca, tc.xs, tc.cp)
	db := buildCertsDB(rng, certs, testDB{active: 1, spare: 4})

	// l3Copy returns the offset in b of the current copy of the byte at
	// off in the last DPFS level.
	l3Copy := func(b []byte, off int) int {
		bits := b[0x600+8:]
		if binary.LittleEndian.Uint32(b[0x600:])>>31 == 1 {
			bits = b[0x600+8+0x80:]
		}

		block := off / testBlock
		c := int(binary.LittleEndian.Uint32(bits[block/32*4:]) >> (31 - block%32) & 1)
		tree := (len(b) - 0x600 - 0x200) / 2

		return 0x600 + 0x200 + c*tree + off
	}

	ivfcL4 := int(binary.LittleEndian.Uint64(db[0x200+0x44+0x10+3*levelDescriptor:])) //nolint:gosec

	tests := []struct {
		name string
		db   func() []byte
		err  error
	}{
		{"empty", func() []byte { return nil }, ErrInvalidCerts},
		{"not DIFF", func() []byte {
			b := slices.Clone(db)
			b[0x100] = 'X'

			return b
		}, ErrInvalidCerts},
		{"table hash", func() []byte {
			b := slices.Clone(db)
			b[0x200+0x50]++

			return b
		}, ErrHashMismatch},
		{"used block", func() []byte {
			b := slices.Clone(db)
			b[l3Copy(b, ivfcL4+0x123)]++

			return b
		}, ErrHashMismatch},
		{"hash level", func() []byte {
			b := slices.Clone(db)
			b[l3Copy(b, 0x10)]++

			return b
		}, ErrHashMismatch},
		{"not CERT", func() []byte { return buildCertsDB(rng, certs, testDB{magic: "CRT!"}) }, ErrInvalidCerts},
		{"short file", func() []byte { return db[:0x1000] }, ErrInvalidCerts},
		{"too large", func() []byte { return make([]byte, certsDBLimit+1) }, ErrInvalidCerts},
		{"bad certificate", func() []byte {
			return buildCertsDB(rng, slices.Concat(tc.ca, tc.xs[:0x100]), testDB{})
		}, ErrInvalidCerts},
		{"missing CP", func() []byte { return buildCertsDB(rng, slices.Concat(tc.ca, tc.xs), testDB{}) }, ErrInvalidCerts},
	}

	for _, tt := range tests {
		db := tt.db() // before t.Parallel, as it may use rng

		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := ReadCertsDB(bytes.NewReader(db))
			assert.ErrorIs(t, err, tt.err)
		})
	}

	// Unused blocks are not checked.
	b := slices.Clone(db)
	b[l3Copy(b, ivfcL4+0x200*(blocks(len(certs)+0x10)+1))]++
	_, err := ReadCertsDB(bytes.NewReader(b))
	require.NoError(t, err)

	_, err = ReadCertsDB(iotestErrReader{})
	assert.ErrorIs(t, err, errTestRead)
}

var errTestRead = errors.New("test read error")

type iotestErrReader struct{}

func (iotestErrReader) Read([]byte) (int, error) { return 0, errTestRead }

func TestParseCertChain(t *testing.T) {
	t.Parallel()

	rng := mrand.New(mrand.NewPCG(5, 6)) //nolint:gosec
	tc := makeTestCerts(t, rng)

	certs, err := ParseCertChain(slices.Concat(tc.cp, tc.ca, tc.xs))
	require.NoError(t, err)
	assert.Equal(t, slices.Concat(tc.ca, tc.xs, tc.cp), certs.chain())

	other := makeTestCerts(t, rng)
	badSig := slices.Clone(tc.xs)
	badSig[0x10]++

	unknownSig := slices.Clone(tc.xs)
	binary.BigEndian.PutUint32(unknownSig, 0x12345)

	unknownKey := slices.Clone(tc.xs)
	binary.BigEndian.PutUint32(unknownKey[0x140+nameSize:], 7)

	for _, b := range [][]byte{
		slices.Concat(tc.ca, badSig, tc.cp),
		slices.Concat(tc.ca, other.xs, tc.cp), // signed by another CA
		slices.Concat(tc.xs, tc.cp),
		slices.Concat(tc.ca, unknownSig, tc.cp),
		slices.Concat(tc.ca, unknownKey, tc.cp),
		slices.Concat(tc.ca, tc.xs, tc.cp[:0x200]),
		{0, 1},
	} {
		_, err := ParseCertChain(b)
		assert.ErrorIs(t, err, ErrInvalidCerts)
	}
}

func testCertsFor(t *testing.T, rng *mrand.Rand) *Certs {
	t.Helper()

	tc := makeTestCerts(t, rng)

	certs, err := ParseCertChain(slices.Concat(tc.ca, tc.xs, tc.cp))
	require.NoError(t, err)

	return certs
}

func writeCIA(t *testing.T, img []byte, certs *Certs, k *Keys) []byte {
	t.Helper()

	var b bytes.Buffer

	require.NoError(t, WriteCIA(&b, bytes.NewReader(img), int64(len(img)), certs, k))

	return b.Bytes()
}

func TestWriteCIA(t *testing.T) {
	t.Parallel()

	rng := mrand.New(mrand.NewPCG(7, 8)) //nolint:gosec
	keys := testKeys(rng)
	certs := testCertsFor(t, rng)

	images := map[string]testImage{
		"ncch":      buildNCCH(rng, keys, testPart{exefs: true, romfs: true}),
		"fixed key": buildNCSD(rng, keys, testPart{exefs: true, romfs: true, fixed: true}),
		"with manual, child and update": buildNCSD(rng, keys,
			testPart{method: Method7x, exefs: true, romfs: true},
			testPart{romfs: true},
			testPart{romfs: true},
			testPart{romfs: true, slot: 7}),
	}

	for _, m := range []Method{MethodOriginal, Method7x, MethodNew93, MethodNew96} {
		for _, v := range []uint16{0, 1, 2} {
			images[fmt.Sprintf("ncsd %s version %d", m, v)] = buildNCSD(rng, keys,
				testPart{method: m, version: v, exefs: true, romfs: true}, testPart{version: v, romfs: true})
		}
	}

	for name, img := range images {
		for form, b := range map[string][]byte{"encrypted": img.encrypted, "decrypted": img.decrypted} {
			t.Run(name+" "+form, func(t *testing.T) {
				t.Parallel()

				cia := writeCIA(t, b, certs, keys)
				require.NoError(t, CheckCIA(bytes.NewReader(cia), int64(len(cia)), bytes.NewReader(b), int64(len(b)), keys))
			})
		}
	}

	// Decrypted games need no keys.
	img := images["with manual, child and update"].decrypted
	cia := writeCIA(t, img, certs, nil)
	require.NoError(t, CheckCIA(bytes.NewReader(cia), int64(len(cia)), bytes.NewReader(img), int64(len(img)), nil))

	// The update partition is left out.
	l, err := readCIALayout(bytes.NewReader(cia), int64(len(cia)))
	require.NoError(t, err)
	assert.Equal(t, []byte{0xe0}, l.bitmap[:1])
}

type errWriter struct{ n int }

func (w *errWriter) Write(p []byte) (int, error) {
	if w.n -= len(p); w.n < 0 {
		return 0, errTestRead
	}

	return len(p), nil
}

type errReaderAt struct {
	r  io.ReaderAt
	at int64
}

func (r errReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off+int64(len(p)) > r.at {
		return 0, errTestRead
	}

	return r.r.ReadAt(p, off) //nolint:wrapcheck
}

//nolint:funlen
func TestWriteCIAErrors(t *testing.T) {
	t.Parallel()

	rng := mrand.New(mrand.NewPCG(9, 10)) //nolint:gosec
	keys := testKeys(rng)
	certs := testCertsFor(t, rng)
	img := buildNCSD(rng, keys, testPart{exefs: true, romfs: true}, testPart{romfs: true})

	edit := func(b []byte, fn func([]byte)) []byte {
		b = slices.Clone(b)
		fn(b)

		return b
	}

	partition0 := int(binary.LittleEndian.Uint32(img.encrypted[ncsdPartitions:])) * testUnit
	partition1 := int(binary.LittleEndian.Uint32(img.encrypted[ncsdPartitions+8:])) * testUnit
	end1 := partition1 + int(binary.LittleEndian.Uint32(img.encrypted[ncsdPartitions+12:]))*testUnit
	exefs := partition0 + int(binary.LittleEndian.Uint32(img.decrypted[partition0+ncchExeFSOffset:]))*testUnit
	icon := exefs + int(exefsEntries(img.decrypted[exefs : exefs+exefsHeaderSize])[2].offset)

	tests := []struct {
		name string
		img  []byte
		keys *Keys
		err  error
	}{
		{"not a ROM", make([]byte, 0x4000), keys, ErrInvalidNCCH},
		{"too short", img.encrypted[:0x100], keys, io.EOF},
		{"no game", edit(img.encrypted, func(b []byte) {
			clear(b[ncsdPartitions : ncsdPartitions+8])
		}), keys, ErrInvalidNCCH},
		{"truncated", img.encrypted[:partition1+0x400], keys, ErrInvalidNCCH},
		{"bad partition", edit(img.encrypted, func(b []byte) { b[partition1+magicOffset] = 'X' }), keys, ErrInvalidNCCH},
		{"game is CFA", buildNCSD(rng, keys, testPart{romfs: true}).encrypted, keys, ErrInvalidNCCH},
		{"no keys", img.encrypted, nil, ErrMissingKey},
		{"wrong keys", img.encrypted, testKeys(rng), ErrHashMismatch},
		{"bad icon", edit(img.decrypted, func(b []byte) { b[icon+0x10]++ }), nil, ErrHashMismatch},
		{"bad ExeFS", edit(img.decrypted, func(b []byte) {
			binary.LittleEndian.PutUint32(b[exefs+0x20+12:], 0x7fffffff) // the icon's size
		}), nil, ErrInvalidNCCH},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := WriteCIA(io.Discard, bytes.NewReader(tt.img), int64(len(tt.img)), certs, tt.keys)
			assert.ErrorIs(t, err, tt.err)
		})
	}

	// Read errors in each pass, and write errors in each section.
	size := int64(len(img.encrypted))

	for _, at := range []int{0, partition0 + 0x300, exefs + 0x10, partition1 + 0x100, end1 - 1} {
		err := WriteCIA(io.Discard, errReaderAt{bytes.NewReader(img.encrypted), int64(at)}, size, certs, keys)
		require.ErrorIs(t, err, errTestRead, "read error at %#x", at)
	}

	cia := writeCIA(t, img.encrypted, certs, keys)

	for _, n := range []int{0, 0x2100, 0x3000, 0x4000, len(cia) - metaSize - 1, len(cia) - 1} {
		err := WriteCIA(&errWriter{n}, bytes.NewReader(img.encrypted), size, certs, keys)
		require.ErrorIs(t, err, errTestRead, "write error after %#x", n)
	}
}
