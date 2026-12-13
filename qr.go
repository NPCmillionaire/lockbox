package main

import (
	"errors"
	"fmt"
	"strings"
)

// Pure-Go QR Code encoder (ISO/IEC 18004, Byte mode, Error Correction Level L,
// Versions 1–12, supporting up to 367 bytes — plenty for local, litterbox,
// Tailscale, and Tor onion share links with #AGE-SECRET-KEY fragments).

type qrVersionSpec struct {
	version    int
	totalCW    int
	ecPerBlock int
	g1Blocks   int
	g1DataCW   int
	g2Blocks   int
	g2DataCW   int
	align      []int
}

// ISO/IEC 18004 Table 9 — Level L, Versions 1..12.
var qrVersionsL = []qrVersionSpec{
	{1, 26, 7, 1, 19, 0, 0, nil},
	{2, 44, 10, 1, 34, 0, 0, []int{6, 18}},
	{3, 70, 15, 1, 55, 0, 0, []int{6, 22}},
	{4, 100, 20, 1, 80, 0, 0, []int{6, 26}},
	{5, 134, 26, 1, 108, 0, 0, []int{6, 30}},
	{6, 172, 18, 2, 68, 0, 0, []int{6, 34}},
	{7, 196, 20, 2, 78, 0, 0, []int{6, 22, 38}},
	{8, 242, 24, 2, 97, 0, 0, []int{6, 24, 42}},
	{9, 292, 30, 2, 116, 0, 0, []int{6, 26, 46}},
	{10, 346, 18, 2, 68, 2, 69, []int{6, 28, 50}},
	{11, 404, 20, 4, 81, 0, 0, []int{6, 30, 54}},
	{12, 466, 24, 2, 92, 2, 93, []int{6, 32, 58}},
}

// qrMatrix represents a square QR symbol (true = dark module).
type qrMatrix struct {
	size int
	mod  [][]bool
	fn   [][]bool // true = function module (not masked / not data)
}

func encodeQR(text string) (*qrMatrix, error) {
	data := []byte(text)
	var spec *qrVersionSpec
	for i := range qrVersionsL {
		s := &qrVersionsL[i]
		totalData := s.g1Blocks*s.g1DataCW + s.g2Blocks*s.g2DataCW
		countBits := 8
		if s.version >= 10 {
			countBits = 16
		}
		capBytes := (totalData*8 - 4 - countBits) / 8
		if len(data) <= capBytes {
			spec = s
			break
		}
	}
	if spec == nil {
		return nil, fmt.Errorf("text too long for QR code (%d bytes)", len(data))
	}

	cw := qrBuildCodewords(data, spec)
	bestScore := 1 << 30
	var best *qrMatrix
	for mask := range 8 {
		m := qrNewMatrix(spec)
		qrPlaceCodewords(m, cw)
		qrApplyMask(m, mask)
		qrPlaceFormat(m, mask)
		if spec.version >= 7 {
			qrPlaceVersion(m, spec.version)
		}
		score := qrPenalty(m)
		if score < bestScore {
			bestScore = score
			best = m
		}
	}
	if best == nil {
		return nil, errors.New("failed to construct QR matrix")
	}
	return best, nil
}

// renderQRTerminal renders a compact, high-contrast QR code for terminals using
// Unicode half-blocks with black foreground on white background so it scans
// reliably on both dark and light terminal themes.
func renderQRTerminal(text string) (string, error) {
	m, err := encodeQR(text)
	if err != nil {
		return "", err
	}
	const quiet = 2
	total := m.size + 2*quiet
	at := func(r, c int) bool {
		rr, cc := r-quiet, c-quiet
		if rr < 0 || cc < 0 || rr >= m.size || cc >= m.size {
			return false
		}
		return m.mod[rr][cc]
	}

	var b strings.Builder
	for r := 0; r < total; r += 2 {
		b.WriteString("\033[30;47m")
		for c := 0; c < total; c++ {
			top := at(r, c)
			bot := false
			if r+1 < total {
				bot = at(r+1, c)
			}
			switch {
			case top && bot:
				b.WriteRune('█')
			case top && !bot:
				b.WriteRune('▀')
			case !top && bot:
				b.WriteRune('▄')
			default:
				b.WriteRune(' ')
			}
		}
		b.WriteString("\033[0m\n")
	}
	return b.String(), nil
}

func qrBuildCodewords(data []byte, spec *qrVersionSpec) []byte {
	totalData := spec.g1Blocks*spec.g1DataCW + spec.g2Blocks*spec.g2DataCW
	var bits []byte
	pushBits := func(val, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, byte((val>>i)&1))
		}
	}
	// Byte mode indicator (0100) + length.
	pushBits(0x4, 4)
	if spec.version >= 10 {
		pushBits(len(data), 16)
	} else {
		pushBits(len(data), 8)
	}
	for _, b := range data {
		pushBits(int(b), 8)
	}
	// Terminator (up to 4 zero bits).
	rem := totalData*8 - len(bits)
	if rem > 4 {
		rem = 4
	}
	pushBits(0, rem)
	// Pad to byte boundary.
	for len(bits)%8 != 0 {
		bits = append(bits, 0)
	}
	dataCW := make([]byte, 0, totalData)
	for i := 0; i < len(bits); i += 8 {
		var v byte
		for j := range 8 {
			v = (v << 1) | bits[i+j]
		}
		dataCW = append(dataCW, v)
	}
	padBytes := [2]byte{0xEC, 0x11}
	for i := 0; len(dataCW) < totalData; i++ {
		dataCW = append(dataCW, padBytes[i%2])
	}

	// Split into blocks and compute Reed-Solomon EC codewords.
	nBlocks := spec.g1Blocks + spec.g2Blocks
	dataBlocks := make([][]byte, 0, nBlocks)
	ecBlocks := make([][]byte, 0, nBlocks)
	gen := rsGenerator(spec.ecPerBlock)
	pos := 0
	for range spec.g1Blocks {
		blk := dataCW[pos : pos+spec.g1DataCW]
		pos += spec.g1DataCW
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, rsRemainder(blk, gen))
	}
	for range spec.g2Blocks {
		blk := dataCW[pos : pos+spec.g2DataCW]
		pos += spec.g2DataCW
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, rsRemainder(blk, gen))
	}

	// Interleave data codewords, then EC codewords.
	out := make([]byte, 0, spec.totalCW)
	maxData := max(spec.g1DataCW, spec.g2DataCW)
	for i := range maxData {
		for _, blk := range dataBlocks {
			if i < len(blk) {
				out = append(out, blk[i])
			}
		}
	}
	for i := range spec.ecPerBlock {
		for _, ec := range ecBlocks {
			out = append(out, ec[i])
		}
	}
	return out
}

func gfMul(a, b byte) byte {
	var res byte
	for range 8 {
		if b&1 != 0 {
			res ^= a
		}
		hi := a & 0x80
		a <<= 1
		if hi != 0 {
			a ^= 0x1d // x^8 + x^4 + x^3 + x^2 + 1
		}
		b >>= 1
	}
	return res
}

func rsGenerator(deg int) []byte {
	poly := []byte{1}
	var root byte = 1
	for range deg {
		next := make([]byte, len(poly)+1)
		for i, c := range poly {
			next[i] ^= c
			next[i+1] ^= gfMul(c, root)
		}
		poly = next
		root = gfMul(root, 2)
	}
	return poly[1:] // drop leading 1
}

func rsRemainder(data, gen []byte) []byte {
	rem := make([]byte, len(gen))
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[len(rem)-1] = 0
		for i, g := range gen {
			rem[i] ^= gfMul(g, factor)
		}
	}
	return rem
}

func qrNewMatrix(spec *qrVersionSpec) *qrMatrix {
	size := spec.version*4 + 17
	m := &qrMatrix{
		size: size,
		mod:  make([][]bool, size),
		fn:   make([][]bool, size),
	}
	for i := range size {
		m.mod[i] = make([]bool, size)
		m.fn[i] = make([]bool, size)
	}
	setFn := func(r, c int, dark bool) {
		if r >= 0 && r < size && c >= 0 && c < size {
			m.mod[r][c] = dark
			m.fn[r][c] = true
		}
	}
	// Finder patterns + separators.
	drawFinder := func(r0, c0 int) {
		for dr := -1; dr <= 7; dr++ {
			for dc := -1; dc <= 7; dc++ {
				dark := false
				if dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6 {
					dist := max(absInt(dr-3), absInt(dc-3))
					dark = dist != 2
				}
				setFn(r0+dr, c0+dc, dark)
			}
		}
	}
	drawFinder(0, 0)
	drawFinder(0, size-7)
	drawFinder(size-7, 0)

	// Timing patterns.
	for i := 8; i < size-8; i++ {
		dark := i%2 == 0
		setFn(6, i, dark)
		setFn(i, 6, dark)
	}

	// Alignment patterns.
	for _, r := range spec.align {
		for _, c := range spec.align {
			if m.fn[r][c] {
				continue
			}
			for dr := -2; dr <= 2; dr++ {
				for dc := -2; dc <= 2; dc++ {
					dist := max(absInt(dr), absInt(dc))
					setFn(r+dr, c+dc, dist != 1)
				}
			}
		}
	}

	// Reserve format info areas + dark module.
	for i := range 9 {
		if i != 6 {
			setFn(8, i, false)
			setFn(i, 8, false)
		}
	}
	for i := range 8 {
		setFn(8, size-1-i, false)
		setFn(size-1-i, 8, false)
	}
	setFn(size-8, 8, true)

	// Reserve version info areas (version >= 7).
	if spec.version >= 7 {
		for i := range 6 {
			for j := range 3 {
				setFn(i, size-11+j, false)
				setFn(size-11+j, i, false)
			}
		}
	}
	return m
}

func qrPlaceCodewords(m *qrMatrix, cw []byte) {
	bitIdx := 0
	totalBits := len(cw) * 8
	up := true
	for right := m.size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for step := range m.size {
			r := step
			if up {
				r = m.size - 1 - step
			}
			for dx := range 2 {
				c := right - dx
				if m.fn[r][c] {
					continue
				}
				dark := false
				if bitIdx < totalBits {
					dark = (cw[bitIdx/8]>>(7-(bitIdx%8)))&1 != 0
					bitIdx++
				}
				m.mod[r][c] = dark
			}
		}
		up = !up
	}
}

func qrApplyMask(m *qrMatrix, mask int) {
	for r := range m.size {
		for c := range m.size {
			if m.fn[r][c] {
				continue
			}
			var invert bool
			switch mask {
			case 0:
				invert = (r+c)%2 == 0
			case 1:
				invert = r%2 == 0
			case 2:
				invert = c%3 == 0
			case 3:
				invert = (r+c)%3 == 0
			case 4:
				invert = (r/2+c/3)%2 == 0
			case 5:
				invert = (r*c)%2+(r*c)%3 == 0
			case 6:
				invert = ((r*c)%2+(r*c)%3)%2 == 0
			case 7:
				invert = ((r+c)%2+(r*c)%3)%2 == 0
			}
			if invert {
				m.mod[r][c] = !m.mod[r][c]
			}
		}
	}
}

func qrPlaceFormat(m *qrMatrix, mask int) {
	// Level L format indicator = 01 (bits 4..3), mask = bits 2..0.
	data := (1 << 3) | mask
	rem := data
	for range 10 {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	bits := ((data << 10) | rem) ^ 0x5412

	// Copy 1: around top-left finder.
	for i := range 6 {
		m.mod[i][8] = (bits>>i)&1 != 0
	}
	m.mod[7][8] = (bits>>6)&1 != 0
	m.mod[8][8] = (bits>>7)&1 != 0
	m.mod[8][7] = (bits>>8)&1 != 0
	for i := 9; i < 15; i++ {
		m.mod[8][14-i] = (bits>>i)&1 != 0
	}
	// Copy 2: bottom-left & top-right.
	for i := range 8 {
		m.mod[8][m.size-1-i] = (bits>>i)&1 != 0
	}
	for i := 8; i < 15; i++ {
		m.mod[m.size-15+i][8] = (bits>>i)&1 != 0
	}
}

func qrPlaceVersion(m *qrMatrix, version int) {
	rem := version
	for range 12 {
		rem = (rem << 1) ^ ((rem >> 11) * 0x1f25)
	}
	bits := (version << 12) | rem
	for i := range 18 {
		dark := (bits>>i)&1 != 0
		a := m.size - 11 + i%3
		b := i / 3
		m.mod[b][a] = dark
		m.mod[a][b] = dark
	}
}

func qrPenalty(m *qrMatrix) int {
	n := m.size
	pen := 0
	// Rule 1: runs of 5+ same-color modules in rows/cols.
	for r := range n {
		run := 1
		for c := 1; c < n; c++ {
			if m.mod[r][c] == m.mod[r][c-1] {
				run++
				if run == 5 {
					pen += 3
				} else if run > 5 {
					pen++
				}
			} else {
				run = 1
			}
		}
	}
	for c := range n {
		run := 1
		for r := 1; r < n; r++ {
			if m.mod[r][c] == m.mod[r-1][c] {
				run++
				if run == 5 {
					pen += 3
				} else if run > 5 {
					pen++
				}
			} else {
				run = 1
			}
		}
	}
	// Rule 2: 2x2 blocks of same color.
	for r := range n - 1 {
		for c := range n - 1 {
			v := m.mod[r][c]
			if v == m.mod[r][c+1] && v == m.mod[r+1][c] && v == m.mod[r+1][c+1] {
				pen += 3
			}
		}
	}
	// Rule 4: dark module balance.
	dark := 0
	for r := range n {
		for c := range n {
			if m.mod[r][c] {
				dark++
			}
		}
	}
	k := absInt(dark*20-n*n*10) / (n * n)
	pen += k * 10
	return pen
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
