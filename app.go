package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	appName    = "OBLEScan"
	appVersion = "1.0.1"
	appAuthor  = "khaled.s.haddad"
	appWebsite = "owlsec.org"
	appTagline = "Bluetooth LE Scanner / Enumerator"
	appModules = "Analyze Capture │ Generate Pcap │ Demo"
	bannerWord = "OBLE"
)

type Config struct {
	Rows       int    `json:"table_rows"`
	SaveDir    string `json:"save_dir"`
	Clipboard  bool   `json:"clipboard"`
	MaxHistory int    `json:"max_history"`
	UTC        bool   `json:"utc_timestamps"`
}

func defaultConfig() Config {
	return Config{Rows: 100, SaveDir: filepath.Join(homeDir, "Documents"), Clipboard: true, MaxHistory: 500}
}

func (c *Config) sanitize() { c.Rows = max(10, min(c.Rows, 5000)) }

func toolSettings() []setting {
	return []setting{
		{"Rows in tables", func() string { return strconv.Itoa(CFG.Rows) }, func() {
			CFG.Rows = askInt("Rows in tables", CFG.Rows, 10, 5000)
		}},
	}
}

func convert(rep *engReport, op, target string) *Report {
	r := newReport(op, target)
	for _, k := range summaryKeys(rep.Summary) {
		r.Add(strings.ReplaceAll(k, "_", " "), rep.Summary[k])
	}
	for _, f := range rep.Findings {
		r.AddFinding(Finding{
			ID: f.ID, Severity: strings.ToUpper(f.Severity), Title: f.Title,
			Subject: f.Entity, Description: f.Detail, Remediation: f.Remediation, ATTCK: f.MITRE,
		})
	}
	if strings.TrimSpace(rep.TextBody) != "" {
		r.Body = rep.TextBody
	}
	r.Note("Offline analysis of a stored capture — OBLEScan uses no radio.")
	return r
}

func isRandomAddr(t string) bool {
	t = strings.ToLower(t)
	// any privacy / random address (resolvable, non-resolvable, static-random, RPA/NRPA)
	return t != "" && t != "public" &&
		(strings.Contains(t, "random") || strings.Contains(t, "resolvable") ||
			strings.Contains(t, "private") || strings.Contains(t, "rpa") || strings.Contains(t, "nrpa"))
}

func stableFingerprint(d *bleDevice) (string, bool) {
	var parts []string
	if strings.TrimSpace(d.Name) != "" {
		parts = append(parts, "name="+d.Name)
	}
	if len(d.UUIDs16) > 0 {
		u := append([]string(nil), d.UUIDs16...)
		sort.Strings(u)
		parts = append(parts, "uuid="+strings.Join(u, ","))
	}
	if d.CompanyID != 0 && (d.FindMy || d.IBeacon) {
		parts = append(parts, fmt.Sprintf("co=%04x", d.CompanyID))
	}
	if len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, "|"), true
}

func trackabilityFindings(res *blResult) []Finding {
	if res == nil {
		return nil
	}
	fpToAddrs := map[string]map[string]bool{}
	var addrs []string
	for a := range res.Devices {
		addrs = append(addrs, a)
	}
	sort.Strings(addrs)
	for _, a := range addrs {
		d := res.Devices[a]
		if !isRandomAddr(d.AddrType) {
			continue
		}
		fp, ok := stableFingerprint(d)
		if !ok {
			continue
		}
		if fpToAddrs[fp] == nil {
			fpToAddrs[fp] = map[string]bool{}
		}
		fpToAddrs[fp][a] = true
	}
	var out []Finding
	var fps []string
	for fp := range fpToAddrs {
		fps = append(fps, fp)
	}
	sort.Strings(fps)
	for _, fp := range fps {
		am := fpToAddrs[fp]
		var al []string
		for a := range am {
			al = append(al, a)
		}
		sort.Strings(al)
		if len(al) >= 2 {
			out = append(out, Finding{
				ID: "BLE-TRACK-ROTATION", Severity: SevHigh,
				Title:   "MAC rotation defeated — device correlatable across addresses",
				Subject: trunc(fp, 48),
				Description: fmt.Sprintf("A stable identifier (%s) appears under %d different random addresses (%s). The privacy address rotation is defeated; this device is continuously trackable.",
					fp, len(al), strings.Join(al, ", ")),
				ATTCK:       []string{"T1040"},
				Remediation: "Disable the stable identifier in advertisements (rotate name/UUIDs with the address), or stop advertising when idle.",
			})
		} else {
			out = append(out, Finding{
				ID: "BLE-TRACK-STABLEID", Severity: SevMedium,
				Title:   "Trackable despite MAC randomization (stable identifier leak)",
				Subject: al[0],
				Description: fmt.Sprintf("Random-address device %s uses a privacy address but leaks a stable identifier (%s), which lets a tracker follow it across address rotations.",
					al[0], fp),
				ATTCK:       []string{"T1040"},
				Remediation: "Stop advertising a static name/service UUID from a privacy-addressed device; rotate payload with the address.",
			})
		}
	}
	return out
}

func analyzeBLE(path string, demo bool) (*Report, error) {
	var rep *engReport
	if demo {
		rep = blDemoReport()
	} else {
		var err error
		rep, err = blAnalyzePath(path)
		if err != nil {
			return nil, err
		}
	}
	src := path
	if demo {
		src = "synthetic-demo"
	}
	r := convert(rep, "BLE Device Enumeration", src)
	for _, f := range trackabilityFindings(blState) {
		r.AddFinding(f)
	}
	return r, nil
}

func moduleAnalyze(ctx context.Context) {
	printHeader("Analyze BLE Capture")
	hintMsg("Feed a Bluetooth-LE capture (.pcap/.pcapng) you already collected.")
	p := askFile("Capture file (pcap / pcapng)")
	r, err := analyzeBLE(cleanPath(p), false)
	if !handleErr(err) {
		return
	}
	finishReport(r)
}

func moduleGenerate(ctx context.Context) {
	printHeader("Generate Synthetic BLE Capture (offline)")
	warnMsg("Writes a synthetic BLE advertising capture to a pcap — no radio is used.")
	data := blSynthCapture()
	okMsg(fmt.Sprintf("Crafted synthetic BLE capture (%d bytes pcap).", len(data)))
	p := saveToLocation(data, "oblescan_synth.pcap")
	if p != "" {
		logResult("Generate Pcap", p, "synthetic BLE advertising capture")
		if askYN("Analyze it now?", true) {
			if r, err := analyzeBLE(p, false); handleErr(err) {
				finishReport(r)
			}
		}
	}
}

func moduleDemo(ctx context.Context) {
	printHeader("Synthetic Demo")
	r, _ := analyzeBLE("", true)
	finishReport(r)
}

var menuItems []menuItem

func init() {
	menuItems = []menuItem{
		{"1", cGreen, "Analyze Capture", "Enumerate BLE devices from a pcap", moduleAnalyze},
		{"2", cMagenta, "Generate Pcap", "Craft a synthetic BLE capture (offline)", moduleGenerate},
		{"3", cCyan, "Demo", "Run the analyzer on a synthetic capture", moduleDemo},
		{"S", cYellow, "Settings", "Rows", moduleSettings},
		{"H", cYellow, "History", "View & search past runs", showHistory},
		{"?", cBlue, "Help", "Usage guide", showHelp},
		{"X", cRed, "Exit", "", nil},
	}
}

func toolHelp(h helpBox) {
	h.Hdr("WHAT IT DOES")
	h.Rows("Offline Bluetooth-LE recon. It parses a pcap/pcapng you already captured",
		"and enumerates advertising devices: AD structures, company IDs, 16-bit",
		"service UUIDs, address type (public/random/resolvable), Apple subtypes and",
		"a device-type classification, then flags privacy / trackability exposure.",
		"It can also write a synthetic BLE advertising capture for testing.")
	h.End()
	h.Hdr("IMPORTANT")
	h.Rows("OBLEScan uses no radio. It reads capture files and writes pcap files to",
		"disk — it never scans, connects to, or transmits to any Bluetooth device.")
	h.End()
	h.Hdr("CLI USAGE  (scripting)")
	h.Rows("OBLEScan --help",
		"OBLEScan --analyze capture.pcapng --json   (exit 3 on HIGH/CRITICAL)",
		"OBLEScan --generate --out synth.pcap",
		"OBLEScan --demo")
	h.End()
}

func cliUsage() {
	u := cliUsageWriter{}
	u.Title()
	u.P("Usage: OBLEScan [ACTION] [OPTIONS]             (no arguments = interactive menu)")
	u.P("DEFENSIVE / recon: parses stored BLE captures; writes pcap files; uses no radio.")
	u.H("Actions")
	u.F("--analyze FILE", "Enumerate BLE devices from a pcap/pcapng")
	u.F("--generate", "Write a synthetic BLE capture")
	u.F("--demo", "Analyze a synthetic capture")
	u.H("Generator options")
	u.F("--out FILE", "Output pcap path (default: ./oblescan_synth.pcap)")
	u.H("Output")
	u.F("--json", "Print the report as JSON")
	u.F("--save FILE", "Save as .txt .json .md .csv .sarif")
	u.F("--no-color", "Disable ANSI colours")
	u.F("--version", "Show version")
	u.P("")
	u.P("Exit status for --analyze: 0 = clean, 3 = HIGH/CRITICAL findings.")
}

func cliMain(args []string) int {
	fs := flag.NewFlagSet(appName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		analyze, outFile, saveFile               string
		doGen, doDemo, jsonOut, noCol, ver, help bool
	)
	fs.StringVar(&analyze, "analyze", "", "")
	fs.BoolVar(&doGen, "generate", false, "")
	fs.BoolVar(&doDemo, "demo", false, "")
	fs.StringVar(&outFile, "out", "", "")
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.StringVar(&saveFile, "save", "", "")
	fs.BoolVar(&noCol, "no-color", false, "")
	fs.BoolVar(&ver, "version", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			cliUsage()
			return 0
		}
		return cliFail(err.Error())
	}
	if noCol || jsonOut {
		noColor = true
	}
	if help {
		cliUsage()
		return 0
	}
	if ver {
		fmt.Println(appName, appVersion)
		return 0
	}
	strong := func(r *Report) int {
		code := cliFinish(r, nil, jsonOut, saveFile)
		if code == 0 {
			for _, f := range r.Findings {
				if sevRank(f.Severity) >= 4 {
					return 3
				}
			}
		}
		return code
	}
	switch {
	case doGen:
		data := blSynthCapture()
		out := firstNonEmpty(outFile, "oblescan_synth.pcap")
		if err := os.WriteFile(cleanPath(out), data, 0o644); err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		r := newReport("Generate Pcap", out)
		r.AddHL("Pcap bytes", strconv.Itoa(len(data)))
		r.Add("Output", out)
		return cliFinish(r, nil, jsonOut, saveFile)
	case doDemo:
		r, _ := analyzeBLE("", true)
		return strong(r)
	default:
		target := analyze
		if target == "" && len(pos) > 0 {
			target = pos[0]
		}
		if target == "" {
			return cliFail("no input (try --analyze FILE, --generate or --demo)")
		}
		r, err := analyzeBLE(cleanPath(target), false)
		if err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		return strong(r)
	}
}
