package main

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

var bleCompanyIDs = map[uint16]string{
	0x004C: "Apple", 0x0006: "Microsoft", 0x00E0: "Google", 0x0075: "Samsung",
	0x0059: "Nordic Semiconductor", 0x009E: "Bose", 0x0087: "Garmin",
	0x0157: "Tile", 0x0171: "Amazon", 0x0030: "ST Microelectronics",
	0x000F: "Broadcom", 0x0499: "Ruuvi", 0x0001: "Ericsson", 0x004F: "Logitech",
	0x02E5: "Espressif", 0x0A9C: "Oculus", 0x0131: "Cypress", 0x0118: "Xiaomi",
}

var bleServiceUUIDs = map[uint16]string{
	0x1800: "Generic Access", 0x1801: "Generic Attribute", 0x180A: "Device Info",
	0x180F: "Battery", 0x180D: "Heart Rate", 0x1812: "HID", 0x1809: "Health Thermometer",
	0x181A: "Env Sensing", 0xFD6F: "COVID Exposure Notification", 0xFEAA: "Eddystone",
	0xFE9F: "Google", 0xFD5A: "Samsung", 0xFDF3: "Amazon", 0xFE07: "Sonos",
	0xFE03: "Amazon", 0xFD44: "Apple (Find My)",
}

type bleDevice struct {
	Addr       string
	AddrType   string // public / random-static / RPA / NRPA
	Company    string
	CompanyID  uint16
	Name       string
	UUIDs16    []string
	Services   []string
	TxPower    int
	HasTxPower bool
	Appearance uint16
	AppleType  string
	Classify   string
	Adverts    int
	Signals    []int
	FindMy     bool
	IBeacon    bool
}

type blResult struct {
	Target  string
	Devices map[string]*bleDevice
	Frames  int
	Adverts int
}

var blState *blResult

func bleReverse(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}

func bleAddrType(random bool, msb byte) string {
	if !random {
		return "public"
	}
	switch msb >> 6 {
	case 0b01:
		return "resolvable-private"
	case 0b00:
		return "non-resolvable-private"
	case 0b11:
		return "static-random"
	}
	return "random"
}

func bleAppleType(sub byte) string {
	switch sub {
	case 0x02:
		return "iBeacon"
	case 0x05:
		return "AirDrop"
	case 0x07:
		return "AirPods/Proximity"
	case 0x09:
		return "AirPlay"
	case 0x0C:
		return "Handoff"
	case 0x10:
		return "Nearby"
	case 0x12:
		return "Find My"
	}
	return fmt.Sprintf("apple-0x%02x", sub)
}

func bleParseAD(ad []byte, d *bleDevice) {
	pos := 0
	for pos < len(ad) {
		l := int(ad[pos])
		if l == 0 || pos+1+l > len(ad) {
			break
		}
		t := ad[pos+1]
		v := ad[pos+2 : pos+1+l]
		switch t {
		case 0x08, 0x09:
			d.Name = sanitizeSSID(string(v))
		case 0x02, 0x03:
			for i := 0; i+2 <= len(v); i += 2 {
				u := binary.LittleEndian.Uint16(v[i:])
				d.UUIDs16 = append(d.UUIDs16, fmt.Sprintf("0x%04X", u))
				if name, ok := bleServiceUUIDs[u]; ok {
					d.Services = append(d.Services, name)
				}
			}
		case 0x16:
			if len(v) >= 2 {
				u := binary.LittleEndian.Uint16(v[0:2])
				if name, ok := bleServiceUUIDs[u]; ok {
					d.Services = append(d.Services, name+" (svc-data)")
				}
			}
		case 0x0A:
			if len(v) >= 1 {
				d.TxPower = int(int8(v[0]))
				d.HasTxPower = true
			}
		case 0x19:
			if len(v) >= 2 {
				d.Appearance = binary.LittleEndian.Uint16(v)
			}
		case 0xFF:
			if len(v) >= 2 {
				cid := binary.LittleEndian.Uint16(v[0:2])
				d.CompanyID = cid
				if name, ok := bleCompanyIDs[cid]; ok {
					d.Company = name
				} else {
					d.Company = fmt.Sprintf("company-0x%04X", cid)
				}
				if cid == 0x004C && len(v) >= 3 {
					d.AppleType = bleAppleType(v[2])
					if v[2] == 0x02 {
						d.IBeacon = true
					}
					if v[2] == 0x12 {
						d.FindMy = true
					}
				}
			}
		}
		pos += 1 + l
	}
}

func bleClassify(d *bleDevice) string {
	switch {
	case d.FindMy:
		return "Find My / AirTag"
	case d.IBeacon:
		return "iBeacon"
	case containsAny(d.Services, "HID"):
		return "HID (keyboard/mouse)"
	case containsAny(d.Services, "Heart Rate", "Health Thermometer", "Env Sensing"):
		return "Wearable/Sensor"
	case containsAny(d.Services, "COVID Exposure Notification"):
		return "Exposure Notification"
	case containsAny(d.Services, "Eddystone"):
		return "Eddystone beacon"
	case d.Company == "Apple" && d.AppleType == "AirPods/Proximity":
		return "AirPods"
	case d.Name != "":
		return "Named device"
	case d.Company != "":
		return d.Company + " device"
	}
	return "Unknown"
}

func containsAny(xs []string, needles ...string) bool {
	for _, x := range xs {
		for _, n := range needles {
			if strings.Contains(x, n) {
				return true
			}
		}
	}
	return false
}

func blExtractAdv(pkt capPacket) (addr string, atype string, ad []byte, ok bool) {
	b := pkt.Data
	switch pkt.LinkType {
	case DLT_BLE_LL:
		if len(b) < 8 {
			return
		}
		b = b[4:] // skip access address
	case DLT_NORDIC_BLE:
		// Nordic header is variable; heuristically skip 10 bytes if present
		if len(b) > 12 {
			b = b[10:]
		}
	default:
		// try as a bare LL PDU
	}
	if len(b) < 8 {
		return
	}
	hdr0 := b[0]
	plen := int(b[1])
	pduType := hdr0 & 0x0F
	random := hdr0&0x40 != 0
	if plen+2 > len(b) {
		plen = len(b) - 2
	}
	payload := b[2 : 2+plen]
	// ADV_IND/ADV_NONCONN/SCAN_RSP etc carry AdvA(6)+AdvData
	if pduType > 6 || len(payload) < 6 {
		return
	}
	addrBytes := bleReverse(payload[0:6])
	addr = macStr(addrBytes)
	atype = bleAddrType(random, addrBytes[0])
	ad = payload[6:]
	ok = true
	return
}

func blAnalyzeCap(cf *capFile, target string) *blResult {
	res := &blResult{Target: target, Devices: map[string]*bleDevice{}}
	for _, pkt := range cf.Packets {
		res.Frames++
		addr, atype, ad, ok := blExtractAdv(pkt)
		if !ok {
			continue
		}
		res.Adverts++
		d := res.Devices[addr]
		if d == nil {
			d = &bleDevice{Addr: addr, AddrType: atype}
			res.Devices[addr] = d
		}
		d.Adverts++
		bleParseAD(ad, d)
		d.Classify = bleClassify(d)
	}
	blState = res
	return res
}

func blBuildReport(res *blResult) *engReport {
	rep := engNewReport(res.Target)
	rep.Summary["Frames"] = strconv.Itoa(res.Frames)
	rep.Summary["Advertisements"] = strconv.Itoa(res.Adverts)
	rep.Summary["Unique Devices"] = strconv.Itoa(len(res.Devices))
	trackable := 0
	for _, d := range blSortedDevices(res) {
		ent := fmt.Sprintf("%s (%s)", d.Addr, d.Name)
		if d.AddrType == "public" || d.AddrType == "static-random" {
			trackable++
			rep.add(engFinding{
				ID: "OBLESCAN-TRACK", Title: "Trackable BLE device (" + d.AddrType + ")", Severity: SevMedium, Score: 5.0,
				Entity: ent, Detail: fmt.Sprintf("Device %s uses a %s address (not rotating); persistently trackable. Type: %s.", d.Addr, d.AddrType, d.Classify),
				Remediation: "Prefer resolvable private addresses (LE Privacy) with periodic rotation.",
				MITRE:       []string{"T1040", "T1592"},
			})
		}
		if d.FindMy {
			rep.add(engFinding{
				ID: "OBLESCAN-FINDMY", Title: "Apple Find My / possible AirTag", Severity: SevHigh, Score: 6.5,
				Entity: ent, Detail: "Device advertises the Apple Find My payload; could be an unwanted tracker (AirTag).",
				Remediation: "If unexpected, investigate for stalking/tracking devices.", MITRE: []string{"T1592"},
			})
		}
		if d.Name != "" {
			rep.add(engFinding{
				ID: "OBLESCAN-NAME", Title: "Device leaks a local name", Severity: SevLow, Score: 2.0,
				Entity: ent, Detail: fmt.Sprintf("Advertises name %q (services: %s); aids fingerprinting.", d.Name, strings.Join(uniq(d.Services), ", ")),
				Remediation: "Avoid broadcasting identifying names in advertisements.", MITRE: []string{"T1592"},
			})
		}
	}
	rep.Summary["Trackable Devices"] = strconv.Itoa(trackable)
	rep.TextBody = blTextBody(res)
	return rep
}

func blTextBody(res *blResult) string {
	var sb strings.Builder
	sb.WriteString("BLE DEVICES\n")
	sb.WriteString(fmt.Sprintf("%-18s %-22s %-18s %-12s %s\n", "ADDRESS", "ADDR-TYPE", "NAME", "COMPANY", "CLASSIFY"))
	for _, d := range blSortedDevices(res) {
		sb.WriteString(fmt.Sprintf("%-18s %-22s %-18s %-12s %s\n", d.Addr, d.AddrType, truncStr(d.Name, 18), truncStr(d.Company, 12), d.Classify))
		if len(d.Services) > 0 {
			sb.WriteString("    services: " + strings.Join(uniq(d.Services), ", ") + "\n")
		}
		if d.AppleType != "" {
			sb.WriteString("    apple    : " + d.AppleType + "\n")
		}
	}
	return sb.String()
}

func blSortedDevices(res *blResult) []*bleDevice {
	out := []*bleDevice{}
	for _, d := range res.Devices {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr < out[j].Addr })
	return out
}

func uniq(xs []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

func bleAD(t byte, data []byte) []byte {
	out := []byte{byte(len(data) + 1), t}
	return append(out, data...)
}

func bleCraftAdv(random bool, addr []byte, ad []byte) []byte {
	aa := []byte{0xd6, 0xbe, 0x89, 0x8e}
	hdr0 := byte(0x00) // ADV_IND
	if random {
		hdr0 |= 0x40
	}
	payload := append(bleReverse(addr), ad...)
	frame := append([]byte{}, aa...)
	frame = append(frame, hdr0, byte(len(payload)))
	frame = append(frame, payload...)
	frame = append(frame, 0x00, 0x00, 0x00) // CRC placeholder
	return frame
}

func blSynthCapture() []byte {
	var frames [][]byte
	// AirTag (Find My), random RPA
	ad1 := append(bleAD(0x01, []byte{0x06}), bleAD(0xFF, []byte{0x4C, 0x00, 0x12, 0x19, 0x10})...)
	frames = append(frames, bleCraftAdv(true, []byte{0x40, 0x11, 0x22, 0x33, 0x44, 0x55}, ad1))
	// Heart-rate wearable, public address, named
	ad2 := append(bleAD(0x01, []byte{0x06}), bleAD(0x03, []byte{0x0D, 0x18})...)
	ad2 = append(ad2, bleAD(0x09, []byte("Polar H10"))...)
	frames = append(frames, bleCraftAdv(false, []byte{0xa0, 0x9e, 0x1a, 0x01, 0x02, 0x03}, ad2))
	// Eddystone beacon, static random
	ad3 := append(bleAD(0x03, []byte{0xAA, 0xFE}), bleAD(0x16, []byte{0xAA, 0xFE, 0x10, 0x00})...)
	frames = append(frames, bleCraftAdv(true, []byte{0xc0, 0xAB, 0xCD, 0xEF, 0x00, 0x01}, ad3))
	// AirPods
	ad4 := bleAD(0xFF, []byte{0x4C, 0x00, 0x07, 0x19})
	frames = append(frames, bleCraftAdv(true, []byte{0x5c, 0x07, 0x54, 0xaa, 0xbb, 0xcc}, ad4))
	return craftWrapPcap(frames, DLT_BLE_LL, 4000)
}

func blAnalyzePath(path string) (*engReport, error) {
	cf, err := loadCapture(path)
	if err != nil {
		return nil, err
	}
	return blBuildReport(blAnalyzeCap(cf, filepath.Base(path))), nil
}

func blDemoReport() *engReport {
	cf, err := parseCaptureBytes(blSynthCapture())
	if err != nil {
		r := engNewReport("synthetic-demo")
		r.add(engFinding{Title: "demo error", Detail: err.Error(), Severity: SevInfo})
		return r
	}
	return blBuildReport(blAnalyzeCap(cf, "synthetic-demo"))
}
