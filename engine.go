package main

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type engFinding struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Score       float64  `json:"score"`
	Entity      string   `json:"entity"`
	Detail      string   `json:"detail"`
	Remediation string   `json:"remediation"`
	MITRE       []string `json:"mitre,omitempty"`
}

type engReport struct {
	Tool      string            `json:"tool"`
	Version   string            `json:"version"`
	Target    string            `json:"target"`
	Generated string            `json:"generated"`
	Grade     string            `json:"grade"`
	Score     float64           `json:"score"`
	Summary   map[string]string `json:"summary"`
	Findings  []engFinding      `json:"findings"`
	TextBody  string            `json:"-"`
}

func engNewReport(target string) *engReport {
	return &engReport{
		Tool:      appName,
		Version:   appVersion,
		Target:    target,
		Generated: time.Now().UTC().Format(time.RFC3339),
		Summary:   map[string]string{},
	}
}

func (rep *engReport) add(f engFinding) {
	if f.Severity == "" {
		f.Severity = scoreToSeverity(f.Score)
	}
	rep.Findings = append(rep.Findings, f)
}

func (rep *engReport) sortFindings() {
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		ri, rj := sevRank(rep.Findings[i].Severity), sevRank(rep.Findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		return rep.Findings[i].Score > rep.Findings[j].Score
	})
}

func (rep *engReport) countBySeverity() map[string]int {
	m := map[string]int{}
	for _, f := range rep.Findings {
		m[strings.ToUpper(f.Severity)]++
	}
	return m
}

func (rep *engReport) computeGrade() {
	penalty := 0.0
	for _, f := range rep.Findings {
		switch strings.ToUpper(f.Severity) {
		case SevCritical:
			penalty += 22
		case SevHigh:
			penalty += 12
		case SevMedium:
			penalty += 6
		case SevLow:
			penalty += 2
		}
	}
	score := clamp(100-penalty, 0, 100)
	rep.Score = score
	rep.Grade = gradeFromScore(score)
}

func summaryKeys(m map[string]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func parseIntList(s string) []int {
	var out []int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			r := strings.SplitN(part, "-", 2)
			a := atoiSafe(r[0])
			b := atoiSafe(r[1])
			if a <= b {
				for i := a; i <= b; i++ {
					out = append(out, i)
				}
			}
		} else {
			out = append(out, atoiSafe(part))
		}
	}
	return out
}

var _ = errors.New

var _ = math.Sqrt

var _ = hex.EncodeToString

var _ = sort.Ints

var _ = filepath.Base

var _ = bufio.NewReader

func craftWrapPcap(frames [][]byte, linktype int, usecStep uint32) []byte {
	var b []byte
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:6], 2)
	binary.LittleEndian.PutUint16(hdr[6:8], 4)
	binary.LittleEndian.PutUint32(hdr[16:20], 262144)
	binary.LittleEndian.PutUint32(hdr[20:24], uint32(linktype))
	b = append(b, hdr...)
	ts := uint32(time.Now().Unix())
	us := uint32(0)
	for _, fr := range frames {
		rec := make([]byte, 16)
		binary.LittleEndian.PutUint32(rec[0:4], ts)
		binary.LittleEndian.PutUint32(rec[4:8], us)
		binary.LittleEndian.PutUint32(rec[8:12], uint32(len(fr)))
		binary.LittleEndian.PutUint32(rec[12:16], uint32(len(fr)))
		b = append(b, rec...)
		b = append(b, fr...)
		us += usecStep
		if us >= 1000000 {
			ts += us / 1000000
			us %= 1000000
		}
	}
	return b
}

func craftBeaconOpen(bssid []byte, ssid string, ch int) []byte {
	var f []byte
	f = append(f, 0x80, 0x00, 0x00, 0x00)
	f = append(f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	f = append(f, bssid...)
	f = append(f, bssid...)
	f = append(f, 0x00, 0x00)
	f = append(f, 0, 0, 0, 0, 0, 0, 0, 0, 0x64, 0x00, 0x11, 0x00)
	f = append(f, eidSSID, byte(len(ssid)))
	f = append(f, []byte(ssid)...)
	f = append(f, eidRates, 0x04, 0x82, 0x84, 0x8b, 0x96)
	f = append(f, eidDSParam, 0x01, byte(ch))
	return f
}

func craftDataEAPOL(fromDS bool, ap, sta, eapol []byte) []byte {
	var f []byte
	if fromDS {
		f = append(f, 0x08, 0x02, 0x00, 0x00)
		f = append(f, sta...)
		f = append(f, ap...)
		f = append(f, sta...)
	} else {
		f = append(f, 0x08, 0x01, 0x00, 0x00)
		f = append(f, ap...)
		f = append(f, sta...)
		f = append(f, ap...)
	}
	f = append(f, 0x00, 0x00)
	f = append(f, 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e)
	f = append(f, eapol...)
	return f
}

func craftProbeReq(client []byte, ssid string) []byte {
	var f []byte
	f = append(f, 0x40, 0x00, 0x00, 0x00)
	f = append(f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	f = append(f, client...)
	f = append(f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	f = append(f, 0x00, 0x00)
	f = append(f, eidSSID, byte(len(ssid)))
	f = append(f, []byte(ssid)...)
	f = append(f, eidRates, 0x04, 0x82, 0x84, 0x8b, 0x96)
	f = append(f, eidExtRates, 0x04, 0x0c, 0x12, 0x18, 0x24)
	return f
}

func craftProbeResp(bssid, client []byte, ssid string, ch int, privacy bool) []byte {
	var f []byte
	f = append(f, 0x50, 0x00, 0x00, 0x00)
	f = append(f, client...)
	f = append(f, bssid...)
	f = append(f, bssid...)
	f = append(f, 0x00, 0x00)
	f = append(f, 0, 0, 0, 0, 0, 0, 0, 0, 0x64, 0x00)
	caps := uint16(0x0021)
	if privacy {
		caps |= 0x0010
	}
	cb := make([]byte, 2)
	binary.LittleEndian.PutUint16(cb, caps)
	f = append(f, cb...)
	f = append(f, eidSSID, byte(len(ssid)))
	f = append(f, []byte(ssid)...)
	f = append(f, eidRates, 0x04, 0x82, 0x84, 0x8b, 0x96)
	f = append(f, eidDSParam, 0x01, byte(ch))
	return f
}

func craftBeaconSec(bssid []byte, ssid string, ch int, sec string) []byte {
	var f []byte
	f = append(f, 0x80, 0x00, 0x00, 0x00)
	f = append(f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	f = append(f, bssid...)
	f = append(f, bssid...)
	f = append(f, 0x00, 0x00)
	f = append(f, 0, 0, 0, 0, 0, 0, 0, 0, 0x64, 0x00)
	caps := uint16(0x0001)
	if sec != "OPEN" {
		caps |= 0x0010
	}
	cb := make([]byte, 2)
	binary.LittleEndian.PutUint16(cb, caps)
	f = append(f, cb...)
	f = append(f, eidSSID, byte(len(ssid)))
	f = append(f, []byte(ssid)...)
	f = append(f, eidRates, 0x08, 0x82, 0x84, 0x8b, 0x96, 0x24, 0x30, 0x48, 0x6c)
	f = append(f, eidDSParam, 0x01, byte(ch))
	switch sec {
	case "WPA2-PSK":
		f = append(f, craftRSN(2, false)...)
	case "WPA3-SAE":
		f = append(f, craftRSN(8, true)...)
	case "WPA2-Enterprise":
		f = append(f, craftRSN(1, false)...)
	}
	return f
}

func craftRSN(akm int, mfpReq bool) []byte {
	var d []byte
	d = append(d, 0x01, 0x00)
	d = append(d, 0x00, 0x0f, 0xac, 0x04)
	d = append(d, 0x01, 0x00)
	d = append(d, 0x00, 0x0f, 0xac, 0x04)
	d = append(d, 0x01, 0x00)
	d = append(d, 0x00, 0x0f, 0xac, byte(akm))
	caps := uint16(0x0000)
	if mfpReq {
		caps |= 0x00c0
	}
	cb := make([]byte, 2)
	binary.LittleEndian.PutUint16(cb, caps)
	d = append(d, cb...)
	ie := []byte{eidRSN, byte(len(d))}
	return append(ie, d...)
}

func parseBeaconLike(f *dot11Frame) (ssid string, ch int, sec string, hidden bool) {
	if len(f.Body) < 12 {
		return "", 0, "OPEN", false
	}
	caps := binary.LittleEndian.Uint16(f.Body[10:12])
	privacy := caps&0x0010 != 0
	ies := parseIEs(f.Body[12:])
	ssid = ieSSID(ies)
	if ssid == "<hidden>" || ssid == "" {
		hidden = true
	}
	ch = ieChannel(ies)
	var rsn rsnInfo
	if r := findIE(ies, eidRSN); r != nil {
		rsn = parseRSN(r)
	}
	sec = securityString(privacy, rsn, parseWPA1(ies))
	return ssid, ch, sec, hidden
}
