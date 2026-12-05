package main

import (
	"bytes"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type byteReader struct {
	b   []byte
	pos int
	le  bool
}

func newReader(b []byte, le bool) *byteReader { return &byteReader{b: b, le: le} }

func (r *byteReader) remaining() int { return len(r.b) - r.pos }

func (r *byteReader) eof() bool { return r.pos >= len(r.b) }

func (r *byteReader) u8() (uint8, bool) {
	if r.pos+1 > len(r.b) {
		return 0, false
	}
	v := r.b[r.pos]
	r.pos++
	return v, true
}

func (r *byteReader) u16() (uint16, bool) {
	if r.pos+2 > len(r.b) {
		return 0, false
	}
	var v uint16
	if r.le {
		v = binary.LittleEndian.Uint16(r.b[r.pos:])
	} else {
		v = binary.BigEndian.Uint16(r.b[r.pos:])
	}
	r.pos += 2
	return v, true
}

func (r *byteReader) u32() (uint32, bool) {
	if r.pos+4 > len(r.b) {
		return 0, false
	}
	var v uint32
	if r.le {
		v = binary.LittleEndian.Uint32(r.b[r.pos:])
	} else {
		v = binary.BigEndian.Uint32(r.b[r.pos:])
	}
	r.pos += 4
	return v, true
}

func (r *byteReader) u64() (uint64, bool) {
	if r.pos+8 > len(r.b) {
		return 0, false
	}
	var v uint64
	if r.le {
		v = binary.LittleEndian.Uint64(r.b[r.pos:])
	} else {
		v = binary.BigEndian.Uint64(r.b[r.pos:])
	}
	r.pos += 8
	return v, true
}

func (r *byteReader) bytes(n int) ([]byte, bool) {
	if n < 0 || r.pos+n > len(r.b) {
		return nil, false
	}
	v := r.b[r.pos : r.pos+n]
	r.pos += n
	return v, true
}

func (r *byteReader) skip(n int) bool {
	if r.pos+n > len(r.b) || n < 0 {
		return false
	}
	r.pos += n
	return true
}

func (r *byteReader) align(n int) {
	if n <= 1 {
		return
	}
	if m := r.pos % n; m != 0 {
		r.pos += n - m
	}
}

func parseHexDump(s string) ([]byte, error) {
	var out []byte
	lines := strings.Split(s, "\n")
	for _, ln := range lines {
		ln = strings.TrimRight(ln, "\r")
		if t := strings.TrimSpace(ln); t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") {
			continue
		}
		// Drop a trailing ASCII pane after 2+ spaces or a '|' guard.
		if i := strings.Index(ln, "  |"); i >= 0 {
			ln = ln[:i]
		}
		fields := strings.Fields(ln)
		// Heuristic: if first field looks like an offset (hex, len>=4, no more
		// hex pairs resembling it), drop it.
		if len(fields) > 1 && looksLikeOffset(fields[0]) {
			fields = fields[1:]
		}
		for _, f := range fields {
			f = strings.TrimPrefix(f, "0x")
			f = strings.TrimPrefix(f, "0X")
			f = strings.TrimSuffix(f, ",")
			f = strings.TrimSuffix(f, ":")
			f = strings.TrimSuffix(f, "h")
			if f == "" {
				continue
			}
			// a chunk may be a run of nibbles with colons (aa:bb:cc)
			f = strings.ReplaceAll(f, ":", "")
			f = strings.ReplaceAll(f, "-", "")
			if !isHexRun(f) {
				continue
			}
			if len(f)%2 == 1 {
				// odd nibble count — ignore trailing nibble gracefully
				f = f[:len(f)-1]
			}
			d, err := hex.DecodeString(f)
			if err != nil {
				continue
			}
			out = append(out, d...)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no hex bytes recovered from input")
	}
	return out, nil
}

func looksLikeOffset(s string) bool {
	s = strings.TrimSuffix(s, ":")
	if len(s) < 4 {
		return false
	}
	return isHexRun(s)
}

func isHexRun(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func hexPreview(b []byte, n int) string {
	if len(b) > n {
		b = b[:n]
	}
	return hex.EncodeToString(b)
}

func hexDumpBlock(b []byte, maxBytes int) string {
	if len(b) > maxBytes {
		b = b[:maxBytes]
	}
	var sb strings.Builder
	for off := 0; off < len(b); off += 16 {
		end := off + 16
		if end > len(b) {
			end = len(b)
		}
		fmt.Fprintf(&sb, "  %04x  ", off)
		for i := off; i < off+16; i++ {
			if i < end {
				fmt.Fprintf(&sb, "%02x ", b[i])
			} else {
				sb.WriteString("   ")
			}
			if i-off == 7 {
				sb.WriteString(" ")
			}
		}
		sb.WriteString(" ")
		for i := off; i < end; i++ {
			c := b[i]
			if c >= 32 && c < 127 {
				sb.WriteByte(c)
			} else {
				sb.WriteByte('.')
			}
		}
		sb.WriteString("\n")
	}
	return sb.String()
}

func macStr(b []byte) string {
	if len(b) < 6 {
		return "00:00:00:00:00:00"
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}

func parseMAC(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "-", ":")
	s = strings.ReplaceAll(s, ".", ":")
	parts := strings.Split(s, ":")
	if len(parts) == 1 && len(s) == 12 {
		// bare 12-nibble form
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 6 {
			return nil, errors.New("invalid MAC")
		}
		return b, nil
	}
	if len(parts) != 6 {
		return nil, errors.New("invalid MAC format")
	}
	out := make([]byte, 6)
	for i, p := range parts {
		if len(p) == 1 {
			p = "0" + p
		}
		v, err := strconv.ParseUint(p, 16, 8)
		if err != nil {
			return nil, err
		}
		out[i] = byte(v)
	}
	return out, nil
}

func macIsBroadcast(b []byte) bool {
	if len(b) < 6 {
		return false
	}
	for _, c := range b[:6] {
		if c != 0xff {
			return false
		}
	}
	return true
}

func macIsMulticast(b []byte) bool {
	return len(b) >= 1 && b[0]&0x01 == 0x01
}

func macIsLocallyAdministered(b []byte) bool {
	return len(b) >= 1 && b[0]&0x02 == 0x02
}

func macRandomizationClass(b []byte) string {
	if len(b) < 6 {
		return "invalid"
	}
	if macIsBroadcast(b) {
		return "broadcast"
	}
	if macIsMulticast(b) {
		return "multicast"
	}
	if macIsLocallyAdministered(b) {
		// Second nibble 2,6,A,E indicate randomized device identifiers.
		switch b[0] & 0x0f {
		case 0x02, 0x06, 0x0a, 0x0e:
			return "randomized"
		}
		return "locally-administered"
	}
	return "global-OUI"
}

func ouiKey(b []byte) string {
	if len(b) < 3 {
		return "000000"
	}
	return fmt.Sprintf("%02X%02X%02X", b[0], b[1], b[2])
}

func lookupVendor(b []byte) string {
	if len(b) < 3 {
		return "Unknown"
	}
	if macIsBroadcast(b) {
		return "Broadcast"
	}
	if macRandomizationClass(b) == "randomized" {
		return "Randomized/Private"
	}
	if v, ok := ouiDB[ouiKey(b)]; ok {
		return v
	}
	return "Unknown"
}

var ouiDB = map[string]string{
	"000C43": "Ralink", "001018": "Broadcom", "00037F": "Atheros",
	"000D93": "Apple", "001451": "Apple", "0017F2": "Apple",
	"001B63": "Apple", "0021E9": "Apple", "002332": "Apple",
	"3C0754": "Apple", "A4C361": "Apple", "F0DBF8": "Apple",
	"DC2B2A": "Apple", "88665A": "Apple", "A85C2C": "Apple",
	"001A11": "Google", "3C5AB4": "Google", "F4F5E8": "Google",
	"DA A1 19": "Google", "D4F547": "Google", "001FF3": "Apple",
	"F8E079": "Samsung", "5C0A5B": "Samsung", "B479A7": "Samsung",
	"0012FB": "Samsung", "002567": "Samsung", "386077": "Samsung",
	"001D0F": "TP-Link", "14CC20": "TP-Link", "50C7BF": "TP-Link",
	"A42BB0": "TP-Link", "C46E1F": "TP-Link", "EC086B": "TP-Link",
	"001A2B": "Cisco", "00400B": "Cisco", "0024C4": "Cisco",
	"58971E": "Cisco", "6400F1": "Cisco", "00059A": "Cisco",
	"0018F3": "ASUSTek", "001BFC": "ASUSTek", "2C56DC": "ASUSTek",
	"50465D": "ASUSTek", "AC220B": "ASUSTek", "D850E6": "ASUSTek",
	"001195": "D-Link", "00265A": "D-Link", "1CBDB9": "D-Link",
	"002401": "D-Link", "C8BE19": "D-Link", "B8A386": "D-Link",
	"000FB5": "Netgear", "00223F": "Netgear", "100D7F": "Netgear",
	"20E52A": "Netgear", "A040A0": "Netgear", "9C3DCF": "Netgear",
	"001601": "Buffalo", "00247E": "Ubiquiti", "0418D6": "Ubiquiti",
	"24A43C": "Ubiquiti", "68D79A": "Ubiquiti", "802AA8": "Ubiquiti",
	"FCECDA": "Ubiquiti", "74ACB9": "Ubiquiti", "B4FBE4": "Ubiquiti",
	"001346": "DLink", "0090A9": "Western Digital", "001C10": "Cisco-Linksys",
	"002369": "Cisco-Linksys", "C0C1C0": "Cisco-Linksys", "48F8B3": "Cisco-Linksys",
	"000625": "Linksys", "001217": "Cisco-Linksys", "0020A6": "Proxim",
	"001CDF": "Belkin", "08863B": "Belkin", "94103E": "Belkin",
	"B4750E": "Belkin", "001501": "Zyxel", "5C6A80": "Zyxel",
	"0013492": "Zyxel", "001349": "Zyxel", "FC3497": "Zyxel",
	"000393": "Apple", "0003AA": "Watlow", "009069": "Juniper",
	"2C6BF5": "Juniper", "3CE5A6": "Hangzhou", "0018E7": "Cameo",
	"001E58": "WistronNe", "001CF0": "D-Link", "001E2A": "Netgear",
	"00037A": "Taiyo", "001E8C": "ASUSTek", "0024B2": "Netgear",
	"0026F2": "Netgear", "E0469A": "Netgear", "C03F0E": "Netgear",
	"00904C": "Epigram", "ACF7F3": "Xiaomi", "286C07": "Xiaomi",
	"640980": "Xiaomi", "F8A45F": "Xiaomi", "742344": "Xiaomi",
	"4CB16C": "Huawei", "002568": "Huawei", "48435A": "Huawei",
	"5CA86A": "Huawei", "80B686": "Huawei", "E8CD2D": "Huawei",
	"001986": "Intel", "001F3B": "Intel", "0024D7": "Intel",
	"7C7A91": "Intel", "A0A8CD": "Intel", "E4A471": "Intel",
	"34E6D7": "Intel", "9CB6D0": "Intel", "5CE0C5": "Intel",
	"001DE1": "Intel", "00037B": "Dlink", "001B2F": "Netgear",
	"002275": "Belkin", "08BD43": "Netgear", "0C8268": "TP-Link",
	"3872C0": "CloudNet", "00156D": "Ubiquiti", "DC9FDB": "Ubiquiti",
	"44D9E7": "Ubiquiti", "788A20": "Ubiquiti", "F09FC2": "Ubiquiti",
	"0CB2B7": "Sonos", "5CAAFD": "Sonos", "949F3E": "Sonos",
	"B8E937": "Sonos", "347E5C": "Sonos", "F0F6C1": "Sonos",
	"001124": "Apple", "002608": "Apple", "0026BB": "Apple",
	"28CFE9": "Apple", "7CD1C3": "Apple", "9027E4": "Apple",
	"C82A14": "Apple", "E0ACCB": "Apple", "F0989D": "Apple",
	"40B395": "Apple", "6C4008": "Apple", "8866A5": "Apple",
}

func readFileString(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func readFileBytes(path string) ([]byte, error) { return os.ReadFile(path) }

func readCSVRecords(path string) ([][]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r := csv.NewReader(bytes.NewReader(b))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	return r.ReadAll()
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

func atoiSafe(s string) int {
	s = strings.TrimSpace(s)
	v, _ := strconv.Atoi(s)
	return v
}

func atofSafe(s string) float64 {
	s = strings.TrimSpace(s)
	v, _ := strconv.ParseFloat(s, 64)
	return v
}

func truncStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 1 {
		return s[:n]
	}
	return s[:n-1] + "…"
}

const (
	DLT_NULL        = 0
	DLT_EN10MB      = 1
	DLT_IEEE802_11  = 105
	DLT_RADIOTAP    = 127
	DLT_PPI         = 192
	DLT_BLUETOOTH   = 201 // BLUETOOTH_HCI_H4_WITH_PHDR
	DLT_BLE_LL      = 251 // BLUETOOTH_LE_LL
	DLT_IEEE802154  = 195 // IEEE802_15_4_WITHFCS
	DLT_IEEE802154B = 230 // IEEE802_15_4_NOFCS
	DLT_NORDIC_BLE  = 272
)

type capPacket struct {
	TsSec    uint32
	TsUsec   uint32
	OrigLen  uint32
	Data     []byte
	LinkType int
	Index    int
}

func (p capPacket) Time() time.Time {
	return time.Unix(int64(p.TsSec), int64(p.TsUsec)*1000).UTC()
}

type capFile struct {
	LinkType int
	Packets  []capPacket
	Format   string
}

func loadCapture(path string) (*capFile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseCaptureBytes(b)
}

func parseCaptureBytes(b []byte) (*capFile, error) {
	if len(b) < 4 {
		return nil, errors.New("file too small")
	}
	magic := binary.BigEndian.Uint32(b[:4])
	switch magic {
	case 0x0a0d0d0a:
		return parsePcapng(b)
	case 0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1:
		return parsePcap(b)
	}
	return nil, errors.New("unrecognized capture magic (not pcap/pcapng)")
}

func parsePcap(b []byte) (*capFile, error) {
	if len(b) < 24 {
		return nil, errors.New("short pcap global header")
	}
	magic := binary.BigEndian.Uint32(b[:4])
	var le bool
	var nano bool
	switch magic {
	case 0xa1b2c3d4:
		le = false
	case 0xd4c3b2a1:
		le = true
	case 0xa1b23c4d:
		le = false
		nano = true
	case 0x4d3cb2a1:
		le = true
		nano = true
	default:
		return nil, errors.New("bad pcap magic")
	}
	_ = nano
	ord := binary.ByteOrder(binary.BigEndian)
	if le {
		ord = binary.LittleEndian
	}
	linktype := int(ord.Uint32(b[20:24]))
	cf := &capFile{LinkType: linktype, Format: "pcap"}
	pos := 24
	idx := 0
	for pos+16 <= len(b) {
		tsSec := ord.Uint32(b[pos : pos+4])
		tsUsec := ord.Uint32(b[pos+4 : pos+8])
		caplen := ord.Uint32(b[pos+8 : pos+12])
		origlen := ord.Uint32(b[pos+12 : pos+16])
		pos += 16
		if caplen > 262144 || pos+int(caplen) > len(b) {
			break
		}
		data := make([]byte, caplen)
		copy(data, b[pos:pos+int(caplen)])
		pos += int(caplen)
		cf.Packets = append(cf.Packets, capPacket{
			TsSec: tsSec, TsUsec: tsUsec, OrigLen: origlen,
			Data: data, LinkType: linktype, Index: idx,
		})
		idx++
	}
	return cf, nil
}

func parsePcapng(b []byte) (*capFile, error) {
	cf := &capFile{Format: "pcapng"}
	pos := 0
	le := true
	linktype := DLT_EN10MB
	for pos+12 <= len(b) {
		btype := binary.LittleEndian.Uint32(b[pos : pos+4])
		blen := binary.LittleEndian.Uint32(b[pos+4 : pos+8])
		if btype == 0x0a0d0d0a {
			// SHB sets byte order via BOM
			if pos+12 <= len(b) {
				bom := binary.LittleEndian.Uint32(b[pos+8 : pos+12])
				le = bom == 0x1a2b3c4d
			}
		}
		if blen < 12 || pos+int(blen) > len(b) {
			break
		}
		ord := binary.ByteOrder(binary.LittleEndian)
		if !le {
			ord = binary.BigEndian
		}
		switch btype {
		case 0x00000001: // Interface Description Block
			if pos+10 <= len(b) {
				linktype = int(ord.Uint16(b[pos+8 : pos+10]))
				cf.LinkType = linktype
			}
		case 0x00000006: // Enhanced Packet Block
			if pos+28 <= len(b) {
				caplen := int(ord.Uint32(b[pos+20 : pos+24]))
				origlen := ord.Uint32(b[pos+24 : pos+28])
				dstart := pos + 28
				if caplen >= 0 && dstart+caplen <= len(b) && caplen < 262144 {
					data := make([]byte, caplen)
					copy(data, b[dstart:dstart+caplen])
					cf.Packets = append(cf.Packets, capPacket{
						OrigLen: origlen, Data: data,
						LinkType: linktype, Index: len(cf.Packets),
					})
				}
			}
		case 0x00000003: // Simple Packet Block
			if pos+12 <= len(b) {
				origlen := ord.Uint32(b[pos+8 : pos+12])
				dstart := pos + 12
				caplen := int(blen) - 16
				if caplen > 0 && dstart+caplen <= len(b) {
					data := make([]byte, caplen)
					copy(data, b[dstart:dstart+caplen])
					cf.Packets = append(cf.Packets, capPacket{
						OrigLen: origlen, Data: data,
						LinkType: linktype, Index: len(cf.Packets),
					})
				}
			}
		}
		pos += int(blen)
	}
	return cf, nil
}

type radiotapInfo struct {
	Present    bool
	Length     int
	TSFT       uint64
	Flags      uint8
	Rate       float64 // Mbps
	ChannelMHz uint16
	ChanFlags  uint16
	SignalDBm  int8
	NoiseDBm   int8
	Antenna    uint8
	HasSignal  bool
	HasRate    bool
	HasChannel bool
	MCS        uint8
	HasMCS     bool
	BadFCS     bool
}

const (
	rtTSFT      = 0
	rtFlags     = 1
	rtRate      = 2
	rtChannel   = 3
	rtFHSS      = 4
	rtDBmSignal = 5
	rtDBmNoise  = 6
	rtLockQual  = 7
	rtTxAtten   = 8
	rtDbTxAtten = 9
	rtDBmTxPow  = 10
	rtAntenna   = 11
	rtDBAnt     = 12
	rtDBAntNo   = 13
	rtMCS       = 19
)

func parseRadiotap(b []byte) (radiotapInfo, []byte) {
	var ri radiotapInfo
	if len(b) < 8 {
		return ri, b
	}
	// it_version(1) it_pad(1) it_len(2) it_present(4...)
	length := int(binary.LittleEndian.Uint16(b[2:4]))
	if length < 8 || length > len(b) {
		return ri, b
	}
	ri.Present = true
	ri.Length = length
	// collect present words (extended bit 31)
	var presents []uint32
	off := 4
	for {
		if off+4 > len(b) {
			break
		}
		p := binary.LittleEndian.Uint32(b[off : off+4])
		presents = append(presents, p)
		off += 4
		if p&(1<<31) == 0 {
			break
		}
	}
	r := newReader(b[:length], true)
	r.pos = off
	has := func(word, bit int) bool {
		if word >= len(presents) {
			return false
		}
		return presents[word]&(1<<uint(bit)) != 0
	}
	// Only parse first present word's common fields in order.
	if has(0, rtTSFT) {
		r.align(8)
		ri.TSFT, _ = r.u64()
	}
	if has(0, rtFlags) {
		v, _ := r.u8()
		ri.Flags = v
		if v&0x40 != 0 {
			ri.BadFCS = true
		}
	}
	if has(0, rtRate) {
		v, _ := r.u8()
		ri.Rate = float64(v) / 2.0
		ri.HasRate = true
	}
	if has(0, rtChannel) {
		r.align(2)
		f, _ := r.u16()
		fl, _ := r.u16()
		ri.ChannelMHz = f
		ri.ChanFlags = fl
		ri.HasChannel = true
	}
	if has(0, rtFHSS) {
		r.skip(2)
	}
	if has(0, rtDBmSignal) {
		v, _ := r.u8()
		ri.SignalDBm = int8(v)
		ri.HasSignal = true
	}
	if has(0, rtDBmNoise) {
		v, _ := r.u8()
		ri.NoiseDBm = int8(v)
	}
	if has(0, rtLockQual) {
		r.align(2)
		r.skip(2)
	}
	if has(0, rtTxAtten) {
		r.align(2)
		r.skip(2)
	}
	if has(0, rtDbTxAtten) {
		r.align(2)
		r.skip(2)
	}
	if has(0, rtDBmTxPow) {
		r.skip(1)
	}
	if has(0, rtAntenna) {
		v, _ := r.u8()
		ri.Antenna = v
	}
	if has(0, rtMCS) {
		if known, ok := r.u8(); ok {
			_ = known
			r.skip(1)
			if mcs, ok2 := r.u8(); ok2 {
				ri.MCS = mcs
				ri.HasMCS = true
			}
		}
	}
	// payload is everything after the radiotap header
	if length <= len(b) {
		return ri, b[length:]
	}
	return ri, b
}

const (
	TypeMgmt = 0
	TypeCtrl = 1
	TypeData = 2
)

const (
	MgmtAssocReq    = 0
	MgmtAssocResp   = 1
	MgmtReassocReq  = 2
	MgmtReassocResp = 3
	MgmtProbeReq    = 4
	MgmtProbeResp   = 5
	MgmtBeacon      = 8
	MgmtATIM        = 9
	MgmtDisassoc    = 10
	MgmtAuth        = 11
	MgmtDeauth      = 12
	MgmtAction      = 13
)

type dot11Frame struct {
	Version   int
	Type      int
	Subtype   int
	ToDS      bool
	FromDS    bool
	MoreFrag  bool
	Retry     bool
	PwrMgmt   bool
	MoreData  bool
	Protected bool
	Order     bool
	Duration  uint16
	Addr1     []byte // RA / DA
	Addr2     []byte // TA / SA
	Addr3     []byte // BSSID / DA / SA
	Addr4     []byte
	SeqNum    int
	FragNum   int
	QoS       uint16
	HasQoS    bool
	Body      []byte // frame body after fixed header (mgmt: starts at fixed params)
	FCSValid  bool
	Raw       []byte
}

func parseDot11(b []byte) (*dot11Frame, error) {
	if len(b) < 10 {
		return nil, errors.New("frame too short for 802.11 header")
	}
	f := &dot11Frame{Raw: b}
	fc := binary.LittleEndian.Uint16(b[0:2])
	f.Version = int(fc & 0x3)
	f.Type = int((fc >> 2) & 0x3)
	f.Subtype = int((fc >> 4) & 0xf)
	f.ToDS = fc&0x0100 != 0
	f.FromDS = fc&0x0200 != 0
	f.MoreFrag = fc&0x0400 != 0
	f.Retry = fc&0x0800 != 0
	f.PwrMgmt = fc&0x1000 != 0
	f.MoreData = fc&0x2000 != 0
	f.Protected = fc&0x4000 != 0
	f.Order = fc&0x8000 != 0
	f.Duration = binary.LittleEndian.Uint16(b[2:4])
	// addr1 always present
	if len(b) >= 10 {
		f.Addr1 = b[4:10]
	}
	off := 10
	if f.Type == TypeCtrl {
		// control frames: variable; only addr1 (and maybe addr2) present
		if len(b) >= 16 {
			f.Addr2 = b[10:16]
		}
		return f, nil
	}
	if len(b) >= 16 {
		f.Addr2 = b[10:16]
		off = 16
	}
	if len(b) >= 22 {
		f.Addr3 = b[16:22]
		off = 22
	}
	if len(b) >= 24 {
		sc := binary.LittleEndian.Uint16(b[22:24])
		f.FragNum = int(sc & 0xf)
		f.SeqNum = int(sc >> 4)
		off = 24
	}
	// 4-address data frame
	if f.Type == TypeData && f.ToDS && f.FromDS {
		if len(b) >= 30 {
			f.Addr4 = b[24:30]
			off = 30
		}
	}
	// QoS data
	if f.Type == TypeData && (f.Subtype&0x08) != 0 {
		if len(b) >= off+2 {
			f.QoS = binary.LittleEndian.Uint16(b[off : off+2])
			f.HasQoS = true
			off += 2
		}
	}
	if off <= len(b) {
		f.Body = b[off:]
	}
	return f, nil
}

func (f *dot11Frame) typeName() string {
	switch f.Type {
	case TypeMgmt:
		return "Management"
	case TypeCtrl:
		return "Control"
	case TypeData:
		return "Data"
	}
	return "Reserved"
}

func (f *dot11Frame) subtypeName() string {
	if f.Type == TypeMgmt {
		switch f.Subtype {
		case MgmtAssocReq:
			return "Assoc Request"
		case MgmtAssocResp:
			return "Assoc Response"
		case MgmtReassocReq:
			return "Reassoc Request"
		case MgmtReassocResp:
			return "Reassoc Response"
		case MgmtProbeReq:
			return "Probe Request"
		case MgmtProbeResp:
			return "Probe Response"
		case MgmtBeacon:
			return "Beacon"
		case MgmtATIM:
			return "ATIM"
		case MgmtDisassoc:
			return "Disassociation"
		case MgmtAuth:
			return "Authentication"
		case MgmtDeauth:
			return "Deauthentication"
		case MgmtAction:
			return "Action"
		}
	}
	if f.Type == TypeData {
		if f.Subtype == 0 {
			return "Data"
		}
		if f.Subtype == 4 {
			return "Null"
		}
		if f.Subtype&0x08 != 0 {
			return "QoS Data"
		}
	}
	if f.Type == TypeCtrl {
		switch f.Subtype {
		case 8:
			return "Block Ack Req"
		case 9:
			return "Block Ack"
		case 11:
			return "RTS"
		case 12:
			return "CTS"
		case 13:
			return "ACK"
		}
	}
	return fmt.Sprintf("Subtype-%d", f.Subtype)
}

func (f *dot11Frame) bssid() []byte {
	switch {
	case f.Type == TypeMgmt:
		return f.Addr3
	case !f.ToDS && !f.FromDS:
		return f.Addr3
	case f.ToDS && !f.FromDS:
		return f.Addr1
	case !f.ToDS && f.FromDS:
		return f.Addr2
	default:
		return f.Addr3
	}
}

type infoElement struct {
	ID   int
	Len  int
	Data []byte
}

const (
	eidSSID      = 0
	eidRates     = 1
	eidDSParam   = 3
	eidTIM       = 5
	eidCountry   = 7
	eidERP       = 42
	eidHTCap     = 45
	eidRSN       = 48
	eidExtRates  = 50
	eidHTInfo    = 61
	eidRMEnabled = 70
	eidExtCap    = 127
	eidVHTCap    = 191
	eidVHTOp     = 192
	eidVendor    = 221
	eidExtension = 255
)

func parseIEs(body []byte) []infoElement {
	var ies []infoElement
	pos := 0
	for pos+2 <= len(body) {
		id := int(body[pos])
		l := int(body[pos+1])
		pos += 2
		if pos+l > len(body) {
			break
		}
		data := body[pos : pos+l]
		ies = append(ies, infoElement{ID: id, Len: l, Data: data})
		pos += l
	}
	return ies
}

func findIE(ies []infoElement, id int) *infoElement {
	for i := range ies {
		if ies[i].ID == id {
			return &ies[i]
		}
	}
	return nil
}

func ieSSID(ies []infoElement) string {
	ie := findIE(ies, eidSSID)
	if ie == nil {
		return ""
	}
	if ie.Len == 0 {
		return "<hidden>"
	}
	s := string(ie.Data)
	// hidden SSIDs can be all-zero
	allZero := true
	for _, c := range ie.Data {
		if c != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return "<hidden>"
	}
	return sanitizeSSID(s)
}

func sanitizeSSID(s string) string {
	var sb strings.Builder
	for _, r := range s {
		if r >= 32 && r < 127 {
			sb.WriteRune(r)
		} else {
			sb.WriteString(fmt.Sprintf("\\x%02x", r))
		}
	}
	return sb.String()
}

func ieChannel(ies []infoElement) int {
	if ie := findIE(ies, eidDSParam); ie != nil && ie.Len >= 1 {
		return int(ie.Data[0])
	}
	if ie := findIE(ies, eidHTInfo); ie != nil && ie.Len >= 1 {
		return int(ie.Data[0])
	}
	return 0
}

func ieSupportedRates(ies []infoElement) []float64 {
	var rates []float64
	for _, id := range []int{eidRates, eidExtRates} {
		if ie := findIE(ies, id); ie != nil {
			for _, r := range ie.Data {
				rates = append(rates, float64(r&0x7f)/2.0)
			}
		}
	}
	return rates
}

type rsnInfo struct {
	Present     bool
	WPA1        bool
	WPA2        bool
	WPA3        bool
	GroupCipher string
	Pairwise    []string
	AKM         []string
	MFPCapable  bool
	MFPRequired bool
	PMKIDs      [][]byte
}

func cipherName(suite [4]byte) string {
	// OUI 00-0F-AC (RSN) / 00-50-F2 (WPA)
	t := suite[3]
	switch t {
	case 0:
		return "Use-Group"
	case 1:
		return "WEP-40"
	case 2:
		return "TKIP"
	case 4:
		return "CCMP-128"
	case 5:
		return "WEP-104"
	case 6:
		return "BIP-CMAC-128"
	case 8:
		return "GCMP-128"
	case 9:
		return "GCMP-256"
	case 10:
		return "CCMP-256"
	}
	return fmt.Sprintf("cipher-%d", t)
}

func akmName(suite [4]byte) string {
	t := suite[3]
	switch t {
	case 1:
		return "802.1X"
	case 2:
		return "PSK"
	case 3:
		return "FT-802.1X"
	case 4:
		return "FT-PSK"
	case 5:
		return "802.1X-SHA256"
	case 6:
		return "PSK-SHA256"
	case 8:
		return "SAE"
	case 9:
		return "FT-SAE"
	case 11:
		return "802.1X-SuiteB"
	case 12:
		return "802.1X-SuiteB-192"
	case 18:
		return "OWE"
	}
	return fmt.Sprintf("akm-%d", t)
}

func parseRSN(ie *infoElement) rsnInfo {
	var ri rsnInfo
	if ie == nil || ie.Len < 2 {
		return ri
	}
	ri.Present = true
	ri.WPA2 = true
	d := ie.Data
	pos := 2 // version
	readSuite := func() ([4]byte, bool) {
		var s [4]byte
		if pos+4 > len(d) {
			return s, false
		}
		copy(s[:], d[pos:pos+4])
		pos += 4
		return s, true
	}
	if g, ok := readSuite(); ok {
		ri.GroupCipher = cipherName(g)
	}
	if pos+2 <= len(d) {
		n := int(binary.LittleEndian.Uint16(d[pos : pos+2]))
		pos += 2
		for i := 0; i < n; i++ {
			if s, ok := readSuite(); ok {
				ri.Pairwise = append(ri.Pairwise, cipherName(s))
			}
		}
	}
	if pos+2 <= len(d) {
		n := int(binary.LittleEndian.Uint16(d[pos : pos+2]))
		pos += 2
		for i := 0; i < n; i++ {
			if s, ok := readSuite(); ok {
				name := akmName(s)
				ri.AKM = append(ri.AKM, name)
				if name == "SAE" || name == "FT-SAE" {
					ri.WPA3 = true
				}
			}
		}
	}
	if pos+2 <= len(d) {
		caps := binary.LittleEndian.Uint16(d[pos : pos+2])
		pos += 2
		ri.MFPRequired = caps&0x0040 != 0
		ri.MFPCapable = caps&0x0080 != 0
		// PMKID count + list
		if pos+2 <= len(d) {
			pc := int(binary.LittleEndian.Uint16(d[pos : pos+2]))
			pos += 2
			for i := 0; i < pc; i++ {
				if pos+16 <= len(d) {
					id := make([]byte, 16)
					copy(id, d[pos:pos+16])
					ri.PMKIDs = append(ri.PMKIDs, id)
					pos += 16
				}
			}
		}
	}
	return ri
}

func parseWPA1(ies []infoElement) bool {
	for _, ie := range ies {
		if ie.ID == eidVendor && ie.Len >= 4 {
			if ie.Data[0] == 0x00 && ie.Data[1] == 0x50 && ie.Data[2] == 0xf2 && ie.Data[3] == 0x01 {
				return true
			}
		}
	}
	return false
}

func securityString(privacy bool, rsn rsnInfo, wpa1 bool) string {
	if rsn.WPA3 {
		if contains(rsn.AKM, "OWE") {
			return "OWE"
		}
		return "WPA3-SAE"
	}
	if rsn.Present {
		if contains(rsn.AKM, "802.1X") || contains(rsn.AKM, "802.1X-SHA256") {
			return "WPA2-Enterprise"
		}
		return "WPA2-PSK"
	}
	if wpa1 {
		return "WPA-TKIP"
	}
	if privacy {
		return "WEP"
	}
	return "OPEN"
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func freqToChannel(mhz int) int {
	switch {
	case mhz == 2484:
		return 14
	case mhz >= 2412 && mhz <= 2472:
		return (mhz - 2407) / 5
	case mhz >= 5160 && mhz <= 5885:
		return (mhz - 5000) / 5
	case mhz >= 5955 && mhz <= 7115: // 6 GHz
		return (mhz - 5950) / 5
	}
	return 0
}

func channelToFreq(ch int) int {
	switch {
	case ch == 14:
		return 2484
	case ch >= 1 && ch <= 13:
		return 2407 + ch*5
	case ch >= 32 && ch <= 177:
		return 5000 + ch*5
	}
	return 0
}

func bandForChannel(ch int) string {
	switch {
	case ch >= 1 && ch <= 14:
		return "2.4GHz"
	case ch >= 32 && ch <= 177:
		return "5GHz"
	case ch >= 1 && ch <= 233:
		return "6GHz"
	}
	return "?"
}

func bandForFreq(mhz int) string {
	switch {
	case mhz >= 2400 && mhz < 2500:
		return "2.4GHz"
	case mhz >= 4900 && mhz < 5900:
		return "5GHz"
	case mhz >= 5925 && mhz <= 7125:
		return "6GHz"
	}
	return "?"
}

func is24NonOverlap(ch int) bool { return ch == 1 || ch == 6 || ch == 11 }

func dfsChannel(ch int) bool {
	return (ch >= 52 && ch <= 64) || (ch >= 100 && ch <= 144)
}

func signalQuality(dbm int) (int, string) {
	q := 2 * (dbm + 100)
	q = clampInt(q, 0, 100)
	label := "Unusable"
	switch {
	case dbm >= -50:
		label = "Excellent"
	case dbm >= -60:
		label = "Good"
	case dbm >= -70:
		label = "Fair"
	case dbm >= -80:
		label = "Weak"
	}
	return q, label
}

type eapolKey struct {
	Valid       bool
	Version     int
	Type        int
	KeyDescType int
	KeyInfo     uint16
	KeyLength   int
	ReplayCtr   uint64
	Nonce       []byte
	KeyIV       []byte
	KeyRSC      []byte
	MIC         []byte
	KeyDataLen  int
	KeyData     []byte
	MsgNum      int // 1..4 within 4-way handshake
	Pairwise    bool
	Install     bool
	ACK         bool
	MICSet      bool
	Secure      bool
	HasPMKID    bool
	PMKID       []byte
}

func parseEAPOL(b []byte) eapolKey {
	var k eapolKey
	if len(b) < 4 {
		return k
	}
	k.Version = int(b[0])
	k.Type = int(b[1])
	plen := int(binary.BigEndian.Uint16(b[2:4]))
	if k.Type != 3 { // 3 = EAPOL-Key
		return k
	}
	body := b[4:]
	if plen <= len(body) {
		body = body[:plen]
	}
	if len(body) < 95 {
		return k
	}
	k.Valid = true
	k.KeyDescType = int(body[0])
	k.KeyInfo = binary.BigEndian.Uint16(body[1:3])
	k.KeyLength = int(binary.BigEndian.Uint16(body[3:5]))
	k.ReplayCtr = binary.BigEndian.Uint64(body[5:13])
	k.Nonce = append([]byte(nil), body[13:45]...)
	k.KeyIV = append([]byte(nil), body[45:61]...)
	k.KeyRSC = append([]byte(nil), body[61:69]...)
	// 69:77 reserved
	k.MIC = append([]byte(nil), body[77:93]...)
	k.KeyDataLen = int(binary.BigEndian.Uint16(body[93:95]))
	if 95+k.KeyDataLen <= len(body) {
		k.KeyData = append([]byte(nil), body[95:95+k.KeyDataLen]...)
	}
	ki := k.KeyInfo
	k.Pairwise = ki&0x0008 != 0
	k.Install = ki&0x0040 != 0
	k.ACK = ki&0x0080 != 0
	k.MICSet = ki&0x0100 != 0
	k.Secure = ki&0x0200 != 0
	// classify message number of 4-way handshake
	switch {
	case k.ACK && !k.MICSet && !k.Install:
		k.MsgNum = 1
	case !k.ACK && k.MICSet && !k.Secure && !k.Install:
		k.MsgNum = 2
	case k.ACK && k.MICSet && k.Install:
		k.MsgNum = 3
	case !k.ACK && k.MICSet && k.Secure && !k.Install:
		k.MsgNum = 4
	}
	// scan key data for PMKID KDE (00-0F-AC type 4)
	k.PMKID, k.HasPMKID = extractPMKID(k.KeyData)
	return k
}

func extractPMKID(kd []byte) ([]byte, bool) {
	pos := 0
	for pos+2 <= len(kd) {
		if kd[pos] != 0xdd {
			// not a KDE; bail (RSN KDE uses 0xdd type)
			break
		}
		l := int(kd[pos+1])
		if pos+2+l > len(kd) {
			break
		}
		kde := kd[pos+2 : pos+2+l]
		if len(kde) >= 4 && kde[0] == 0x00 && kde[1] == 0x0f && kde[2] == 0xac && kde[3] == 0x04 {
			if len(kde) >= 20 {
				return append([]byte(nil), kde[4:20]...), true
			}
		}
		pos += 2 + l
	}
	return nil, false
}

func findEAPOLInPayload(body []byte) []byte {
	snap := []byte{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e}
	if idx := bytes.Index(body, snap); idx >= 0 {
		return body[idx+8:]
	}
	// try raw 888E
	e := []byte{0x88, 0x8e}
	if idx := bytes.Index(body, e); idx >= 0 && idx+2 < len(body) {
		return body[idx+2:]
	}
	return nil
}
