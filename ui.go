package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
	"unsafe"
)

const (
	cRed     = "\033[91m"
	cGreen   = "\033[92m"
	cYellow  = "\033[93m"
	cCyan    = "\033[96m"
	cWhite   = "\033[97m"
	cBold    = "\033[1m"
	cReset   = "\033[0m"
	cMagenta = "\033[95m"
	cBlue    = "\033[94m"
	cDim     = "\033[2m"
	cOrange  = "\033[38;5;214m"

	cursorHide = "\033[?25l"
	cursorShow = "\033[?25h"
	eraseLine  = "\033[2K"
)

var (
	stdoutTTY = isTTY(os.Stdout)
	noColor   = os.Getenv("NO_COLOR") != "" || !stdoutTTY
	ansiRe    = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
)

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func color(text string, clrs ...string) string {
	if noColor || len(clrs) == 0 {
		return text
	}
	return strings.Join(clrs, "") + text + cReset
}

// stripANSI removes escape codes so widths can be measured.
func stripANSI(s string) string { return ansiRe.ReplaceAllString(s, "") }

func visLen(s string) int { return utf8.RuneCountInString(stripANSI(s)) }

func padRight(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

func padLeft(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return strings.Repeat(" ", d) + s
	}
	return s
}

func trunc(s string, n int) string {
	r := []rune(s)
	if n < 2 || len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func clearScreen() {
	if stdoutTTY {
		fmt.Print("\033[H\033[2J\033[3J")
	}
}

type winsize struct{ Row, Col, Xpixel, Ypixel uint16 }

func terminalWidth() int {
	ws := &winsize{}
	for _, fd := range []uintptr{os.Stdout.Fd(), os.Stdin.Fd(), os.Stderr.Fd()} {
		r, _, _ := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(ws)))
		if r == 0 && ws.Col > 0 {
			return int(ws.Col)
		}
	}
	if c, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && c > 0 {
		return c
	}
	return 80
}

func lineWidth() int { return min(terminalWidth(), 70) }

var glyphs = map[rune][]string{
	'A': {" █████╗ ", "██╔══██╗", "███████║", "██╔══██║", "██║  ██║", "╚═╝  ╚═╝"},
	'B': {"██████╗ ", "██╔══██╗", "██████╔╝", "██╔══██╗", "██████╔╝", "╚═════╝ "},
	'C': {" ██████╗", "██╔════╝", "██║     ", "██║     ", "╚██████╗", " ╚═════╝"},
	'D': {"██████╗ ", "██╔══██╗", "██║  ██║", "██║  ██║", "██████╔╝", "╚═════╝ "},
	'E': {"███████╗", "██╔════╝", "█████╗  ", "██╔══╝  ", "███████╗", "╚══════╝"},
	'F': {"███████╗", "██╔════╝", "█████╗  ", "██╔══╝  ", "██║     ", "╚═╝     "},
	'G': {" ██████╗ ", "██╔════╝ ", "██║  ███╗", "██║   ██║", "╚██████╔╝", " ╚═════╝ "},
	'H': {"██╗  ██╗", "██║  ██║", "███████║", "██╔══██║", "██║  ██║", "╚═╝  ╚═╝"},
	'I': {"██╗", "██║", "██║", "██║", "██║", "╚═╝"},
	'K': {"██╗  ██╗", "██║ ██╔╝", "█████╔╝ ", "██╔═██╗ ", "██║  ██╗", "╚═╝  ╚═╝"},
	'M': {"███╗   ███╗", "████╗ ████║", "██╔████╔██║", "██║╚██╔╝██║", "██║ ╚═╝ ██║", "╚═╝     ╚═╝"},
	'N': {"███╗   ██╗", "████╗  ██║", "██╔██╗ ██║", "██║╚██╗██║", "██║ ╚████║", "╚═╝  ╚═══╝"},
	'O': {" ██████╗ ", "██╔═══██╗", "██║   ██║", "██║   ██║", "╚██████╔╝", " ╚═════╝ "},
	'R': {"██████╗ ", "██╔══██╗", "██████╔╝", "██╔══██╗", "██║  ██║", "╚═╝  ╚═╝"},
	'S': {"███████╗", "██╔════╝", "███████╗", "╚════██║", "███████║", "╚══════╝"},
	'T': {"████████╗", "╚══██╔══╝", "   ██║   ", "   ██║   ", "   ██║   ", "   ╚═╝   "},
	'U': {"██╗   ██╗", "██║   ██║", "██║   ██║", "██║   ██║", "╚██████╔╝", " ╚═════╝ "},
	'V': {"██╗   ██╗", "██║   ██║", "██║   ██║", "╚██╗ ██╔╝", " ╚████╔╝ ", "  ╚═══╝  "},
	'W': {"██╗    ██╗", "██║    ██║", "██║ █╗ ██║", "██║███╗██║", "╚███╔███╔╝", " ╚══╝╚══╝ "},
	'Y': {"██╗   ██╗", "╚██╗ ██╔╝", " ╚████╔╝ ", "  ╚██╔╝  ", "   ██║   ", "   ╚═╝   "},
	'J': {"     ██╗", "     ██║", "     ██║", "██   ██║", "╚█████╔╝", " ╚════╝ "},
	'L': {"██╗     ", "██║     ", "██║     ", "██║     ", "███████╗", "╚══════╝"},
	'P': {"██████╗ ", "██╔══██╗", "██████╔╝", "██╔═══╝ ", "██║     ", "╚═╝     "},
	'1': {" ██╗", "███║", "╚██║", " ██║", " ██║", " ╚═╝"},
	'3': {"██████╗ ", "╚════██╗", " █████╔╝", " ╚═══██╗", "██████╔╝", "╚═════╝ "},
}

func bigText(word string) []string {
	rows := make([]string, 6)
	for _, ch := range word {
		g, ok := glyphs[ch]
		if !ok {
			g = []string{"  ", "  ", "  ", "  ", "  ", "  "}
		}
		w := 0
		for _, l := range g {
			w = max(w, utf8.RuneCountInString(l))
		}
		for i := range rows {
			rows[i] += padRight(g[i], w)
		}
	}
	return rows
}

func banner() {
	w := terminalWidth()
	art := bigText(bannerWord)
	if visLen(art[0])+3 > w {
		half := (len([]rune(bannerWord)) + 1) / 2
		r := []rune(bannerWord)
		art = append(bigText(string(r[:half])), bigText(string(r[half:]))...)
	}
	fmt.Println()
	for _, l := range art {
		fmt.Println(color(" "+strings.TrimRight(l, " "), cCyan))
	}
	fmt.Println(color(fmt.Sprintf("  %s  v%s", appTagline, appVersion), cMagenta+cBold))
	fmt.Println(color("  "+appModules, cWhite))
	fmt.Println()
	fmt.Println(color("  Author  : ", cDim) + color(appAuthor, cCyan) +
		color("   │   Website : ", cDim) + color(appWebsite, cCyan))
	fmt.Println(color(strings.Repeat("─", lineWidth()), cCyan))
	fmt.Println()
}

func printHeader(title string) {
	w := lineWidth()
	fmt.Println()
	fmt.Println(color(strings.Repeat("─", w), cCyan))
	fmt.Println(color("  ◈  "+title, cBold+cCyan))
	fmt.Println(color(strings.Repeat("─", w), cCyan))
}

func section(title string) {
	fmt.Println()
	fmt.Println(color("  ┌─ "+title, cYellow+cBold))
}

func okMsg(msg string) { fmt.Printf("  %s %s\n", color("[✔]", cGreen), color(msg, cWhite)) }

func errMsg(msg string) { fmt.Printf("  %s %s\n", color("[✘]", cRed+cBold), color(msg, cWhite)) }

func warnMsg(msg string) { fmt.Printf("  %s %s\n", color("[!]", cOrange), color(msg, cOrange)) }

func infoMsg(msg string) { fmt.Printf("  %s %s\n", color("[*]", cYellow), color(msg, cDim)) }

func hintMsg(msg string) { fmt.Printf("  %s %s\n", color("[→]", cBlue), color(msg, cDim)) }

func kv(label, value string) {
	fmt.Printf("    %s %s\n", color(padRight(label, 11)+":", cCyan), color(value, cWhite))
}

func kvHL(label, value string) {
	fmt.Printf("    %s %s\n", color(padRight(label, 11)+":", cCyan), color(value, cGreen+cBold))
}

// resultBlock prints text inside a "│" gutter, truncating very long output.
func resultBlock(text string, limit int) {
	r := []rune(text)
	more := 0
	if limit > 0 && len(r) > limit {
		more = len(r) - limit
		r = r[:limit]
	}
	for _, l := range strings.Split(string(r), "\n") {
		fmt.Println(color("  │  ", cDim) + color(l, cWhite))
	}
	if more > 0 {
		fmt.Println(color(fmt.Sprintf("  │  … [%s more characters]", groupDigits(int64(more))), cDim))
	}
}

func stamp() string {
	t := time.Now()
	if CFG.UTC {
		t = t.UTC()
	}
	return t.Format("2006-01-02 15:04:05")
}

func progressBar(frac float64, width int) string {
	frac = math.Max(0, math.Min(1, frac))
	n := int(frac * float64(width))
	return color(strings.Repeat("█", n), cGreen) + color(strings.Repeat("░", width-n), cDim)
}

func liveLine(s string) {
	if stdoutTTY {
		fmt.Print("\r" + eraseLine + s)
	}
}

func endLive() {
	if stdoutTTY {
		fmt.Print("\r" + eraseLine)
	}
}

func restoreTerminal() {
	if stdoutTTY {
		fmt.Print(cursorShow)
	}
}

var spinFrames = []rune("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")

// withSpinner runs fn while animating a spinner and returns its result.
func withSpinner[T any](msg string, fn func() (T, error)) (T, error) {
	if !stdoutTTY {
		return fn()
	}
	var res T
	var ferr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		res, ferr = fn()
	}()
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	fmt.Print(cursorHide)
	defer fmt.Print(cursorShow)
	for i := 0; ; i++ {
		select {
		case <-done:
			endLive()
			return res, ferr
		case <-t.C:
			liveLine(fmt.Sprintf("  %s %s", color(string(spinFrames[i%len(spinFrames)]), cCyan), color(msg, cDim)))
		}
	}
}

// progressTracker renders a live progress line for long jobs (files, bytes).
type progressTracker struct {
	label       string
	total, done atomic.Int64
	items       atomic.Int64
	itemsTotal  int64
	start       time.Time
	stop, fin   chan struct{}
	show        bool
}

func startProgress(label string, totalBytes, totalItems int64, show bool) *progressTracker {
	p := &progressTracker{label: label, itemsTotal: totalItems, start: time.Now(),
		stop: make(chan struct{}), fin: make(chan struct{}), show: show && stdoutTTY}
	p.total.Store(totalBytes)
	if p.show {
		fmt.Print(cursorHide)
	}
	go func() {
		defer close(p.fin)
		t := time.NewTicker(150 * time.Millisecond)
		defer t.Stop()
		for i := 0; ; i++ {
			select {
			case <-p.stop:
				return
			case <-t.C:
				if p.show {
					p.render(i)
				}
			}
		}
	}()
	return p
}

func (p *progressTracker) render(i int) {
	done, total := p.done.Load(), p.total.Load()
	el := time.Since(p.start).Seconds()
	frac := 0.0
	if total > 0 {
		frac = float64(done) / float64(total)
	} else if p.itemsTotal > 0 {
		frac = float64(p.items.Load()) / float64(p.itemsTotal)
	}
	sep := color(" │ ", cDim)
	line := fmt.Sprintf("  %s %s %s", color(string(spinFrames[i%len(spinFrames)]), cCyan),
		progressBar(frac, 22), color(fmt.Sprintf("%5.1f%%", frac*100), cWhite))
	if p.itemsTotal > 0 {
		line += sep + color(fmt.Sprintf("%d/%d %s", p.items.Load(), p.itemsTotal, p.label), cWhite)
	} else if p.label != "" {
		line += sep + color(p.label, cWhite)
	}
	if done > 0 {
		line += sep + color(humanBytes(float64(done)), cWhite)
		if el > 0 {
			line += sep + color(humanBytes(float64(done)/el)+"/s", cGreen+cBold)
		}
	}
	liveLine(line)
}

func (p *progressTracker) Stop() time.Duration {
	select {
	case <-p.stop:
	default:
		close(p.stop)
	}
	<-p.fin
	if p.show {
		endLive()
		fmt.Print(cursorShow)
	}
	return time.Since(p.start)
}

func table(headers []string, rows [][]string, colColors []string) {
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = visLen(h)
	}
	for _, row := range rows {
		for i, cell := range row {
			if i < len(widths) {
				widths[i] = max(widths[i], visLen(cell))
			}
		}
	}
	hdr := make([]string, len(headers))
	sep := make([]string, len(headers))
	for i, h := range headers {
		hdr[i] = color(padRight(h, widths[i]), cCyan+cBold)
		sep[i] = strings.Repeat("─", widths[i])
	}
	fmt.Println("  " + strings.Join(hdr, " │ "))
	fmt.Println(color("  "+strings.Join(sep, "─┼─"), cDim))
	for _, row := range rows {
		cells := make([]string, len(headers))
		for i := range headers {
			v := ""
			if i < len(row) {
				v = row[i]
			}
			clr := cWhite
			if i < len(colColors) && colColors[i] != "" {
				clr = colColors[i]
			}
			if strings.Contains(v, "\033[") {
				cells[i] = padRight(v, widths[i])
			} else {
				cells[i] = color(v, clr) + strings.Repeat(" ", max(0, widths[i]-visLen(v)))
			}
		}
		fmt.Println("  " + strings.Join(cells, color(" │ ", cDim)))
	}
}

func humanBytes(b float64) string {
	switch {
	case b >= 1<<40:
		return fmt.Sprintf("%.2f TiB", b/(1<<40))
	case b >= 1<<30:
		return fmt.Sprintf("%.2f GiB", b/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.2f MiB", b/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.2f KiB", b/(1<<10))
	default:
		return fmt.Sprintf("%.0f B", b)
	}
}

func groupDigits(n int64) string {
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	if neg {
		s = s[1:]
	}
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

func msOf(d time.Duration) float64 { return float64(d.Nanoseconds()) / 1e6 }

func fmtMs(ms float64) string {
	switch {
	case ms >= 1000:
		return fmt.Sprintf("%.2f s", ms/1000)
	case ms >= 100:
		return fmt.Sprintf("%.0f ms", ms)
	case ms > 0 && ms < 1:
		return fmt.Sprintf("%.1f µs", ms*1000)
	default:
		return fmt.Sprintf("%.2f ms", ms)
	}
}

func fmtDur(d time.Duration) string {
	if d < time.Second {
		return fmtMs(msOf(d))
	}
	if d < time.Minute {
		return fmt.Sprintf("%.2f s", d.Seconds())
	}
	d = d.Round(time.Second)
	h, m, s := int(d.Hours()), int(d.Minutes())%60, int(d.Seconds())%60
	if h >= 24 {
		return fmt.Sprintf("%dd %02dh %02dm", h/24, h%24, m)
	}
	if h > 0 {
		return fmt.Sprintf("%dh %02dm %02ds", h, m, s)
	}
	return fmt.Sprintf("%dm %02ds", m, s)
}

// fmtSecs formats a duration given in seconds compactly (e.g. 59.8s, 4.5m, 2.1h).
func fmtSecs(sec float64) string {
	switch {
	case sec >= 86400:
		return fmt.Sprintf("%.1fd", sec/86400)
	case sec >= 3600:
		return fmt.Sprintf("%.1fh", sec/3600)
	case sec >= 60:
		return fmt.Sprintf("%.1fm", sec/60)
	case sec >= 1:
		return fmt.Sprintf("%.1fs", sec)
	default:
		return fmt.Sprintf("%.0fms", sec*1000)
	}
}

type statSet struct {
	N                     int
	Min, Max, Mean, Stdev float64
	P10, P50, P90, P99    float64
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 {
		return sorted[0]
	}
	pos := p / 100 * float64(len(sorted)-1)
	lo, hi := int(math.Floor(pos)), int(math.Ceil(pos))
	return sorted[lo] + (sorted[hi]-sorted[lo])*(pos-float64(lo))
}

func computeStats(v []float64) statSet {
	s := statSet{N: len(v)}
	if len(v) == 0 {
		return s
	}
	sorted := append([]float64(nil), v...)
	sort.Float64s(sorted)
	s.Min, s.Max = sorted[0], sorted[len(sorted)-1]
	sum := 0.0
	for _, x := range v {
		sum += x
	}
	s.Mean = sum / float64(len(v))
	ss := 0.0
	for _, x := range v {
		ss += (x - s.Mean) * (x - s.Mean)
	}
	s.Stdev = math.Sqrt(ss / float64(len(v)))
	s.P10, s.P50 = percentile(sorted, 10), percentile(sorted, 50)
	s.P90, s.P99 = percentile(sorted, 90), percentile(sorted, 99)
	return s
}

func sparkline(v []float64, width int) string {
	if len(v) == 0 {
		return ""
	}
	if len(v) > width {
		out := make([]float64, width)
		for i := range out {
			a, b := i*len(v)/width, (i+1)*len(v)/width
			if b <= a {
				b = a + 1
			}
			s := 0.0
			for _, x := range v[a:b] {
				s += x
			}
			out[i] = s / float64(b-a)
		}
		v = out
	}
	bars := []rune("▁▂▃▄▅▆▇█")
	hi := 0.0
	for _, x := range v {
		hi = math.Max(hi, x)
	}
	var b strings.Builder
	for _, x := range v {
		i := 0
		if hi > 0 {
			i = int(x / hi * float64(len(bars)-1))
		}
		b.WriteRune(bars[max(0, min(i, len(bars)-1))])
	}
	return color(b.String(), cCyan)
}

func hbar(frac float64, width int, clr string) string {
	frac = math.Max(0, math.Min(1, frac))
	n := int(math.Round(frac * float64(width)))
	if frac > 0 && n == 0 {
		n = 1
	}
	return color(strings.Repeat("█", n), clr) + color(strings.Repeat("░", width-n), cDim)
}

func shannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var f [256]int
	for _, b := range data {
		f[b]++
	}
	e := 0.0
	n := float64(len(data))
	for _, c := range f {
		if c > 0 {
			p := float64(c) / n
			e -= p * math.Log2(p)
		}
	}
	if e == 0 {
		return 0
	}
	return e
}

func entropyBar(ent float64) string {
	clr := cGreen
	if ent >= 7.2 {
		clr = cRed
	} else if ent >= 5.5 {
		clr = cYellow
	}
	return hbar(ent/8, 24, clr)
}

func printableRatio(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	if !utf8.Valid(b) {
		n := 0
		for _, c := range b {
			if c >= 32 && c < 127 || c == '\n' || c == '\r' || c == '\t' {
				n++
			}
		}
		return float64(n) / float64(len(b))
	}
	total, ok := 0, 0
	for _, r := range string(b) {
		total++
		if r == '\n' || r == '\r' || r == '\t' || (r >= 32 && r != 127 && !(r >= 0x80 && r < 0xA0)) {
			ok++
		}
	}
	return float64(ok) / float64(total)
}

type cancelSignal struct{}

type eofSignal struct{}

var (
	inLines  = make(chan string)
	inEOF    = make(chan struct{})
	inOnce   sync.Once
	opMu     sync.Mutex
	opCtx    = context.Background()
	opCancel context.CancelFunc
)

func startStdinPump() {
	inOnce.Do(func() {
		go func() {
			r := bufio.NewReaderSize(os.Stdin, 1<<20)
			for {
				s, err := r.ReadString('\n')
				if s != "" {
					inLines <- strings.TrimRight(s, "\r\n")
				}
				if err != nil {
					close(inEOF)
					return
				}
			}
		}()
	})
}

func readLine(ctx context.Context) string {
	startStdinPump()
	select {
	case s := <-inLines:
		return s
	case <-inEOF:
		panic(eofSignal{})
	case <-ctx.Done():
		panic(cancelSignal{})
	}
}

func currentCtx() context.Context {
	opMu.Lock()
	defer opMu.Unlock()
	return opCtx
}

func beginOp() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	opMu.Lock()
	opCtx, opCancel = ctx, cancel
	opMu.Unlock()
	return ctx
}

func endOp() {
	opMu.Lock()
	if opCancel != nil {
		opCancel()
	}
	opCtx, opCancel = context.Background(), nil
	opMu.Unlock()
}

// freshCtx starts a new operation context after a live view was stopped
// with Ctrl+C, so the summary prompts still work.
func freshCtx() context.Context {
	endOp()
	return beginOp()
}

func installSignals() {
	ch := make(chan os.Signal, 2)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	go func() {
		for sig := range ch {
			opMu.Lock()
			ctx, cancel := opCtx, opCancel
			opMu.Unlock()
			if sig == os.Interrupt && cancel != nil && ctx.Err() == nil {
				cancel()
				continue
			}
			restoreTerminal()
			fmt.Println(color("\n\n  [!] Interrupted. Goodbye!\n", cYellow))
			os.Exit(0)
		}
	}()
}

func ask(label string) string {
	fmt.Print(color("  [»] "+label+": ", cCyan))
	return strings.TrimSpace(readLine(currentCtx()))
}

// askRaw keeps leading/trailing spaces (for literal text input).
func askRaw(label string) string {
	fmt.Print(color("  [»] "+label+": ", cCyan))
	return readLine(currentCtx())
}

func askDefault(label, def string) string {
	s := ask(fmt.Sprintf("%s [%s]", label, def))
	if s == "" {
		return def
	}
	return s
}

func askRequired(label string) string {
	for {
		if s := ask(label); s != "" {
			return s
		}
		errMsg("A value is required.")
	}
}

func askInt(label string, def, lo, hi int) int {
	for {
		s := askDefault(label, strconv.Itoa(def))
		v, err := strconv.Atoi(strings.ReplaceAll(s, ",", ""))
		if err == nil && v >= lo && v <= hi {
			return v
		}
		errMsg(fmt.Sprintf("Enter a whole number between %d and %d.", lo, hi))
	}
}

func askFloat(label string, def, lo, hi float64) float64 {
	for {
		s := askDefault(label, strconv.FormatFloat(def, 'f', -1, 64))
		v, err := strconv.ParseFloat(s, 64)
		if err == nil && v >= lo && v <= hi {
			return v
		}
		errMsg(fmt.Sprintf("Enter a number between %g and %g.", lo, hi))
	}
}

func askYN(label string, def bool) bool {
	h := "[y/N]"
	if def {
		h = "[Y/n]"
	}
	fmt.Print(color(fmt.Sprintf("  [»] %s %s: ", label, h), cYellow))
	s := strings.ToLower(strings.TrimSpace(readLine(currentCtx())))
	if s == "" {
		return def
	}
	return s == "y" || s == "yes"
}

func cleanPath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.Trim(p, `'"`)
	if strings.HasPrefix(p, "file://") {
		if u, err := url.PathUnescape(strings.TrimPrefix(p, "file://")); err == nil {
			p = u
		}
	}
	return expandHome(p)
}

// askFile asks for an existing regular file (drag-and-drop quotes are removed).
func askFile(label string) string {
	for {
		p := cleanPath(askRequired(label))
		st, err := os.Stat(p)
		switch {
		case err != nil:
			errMsg("Not found: " + p)
		case st.IsDir():
			errMsg("That is a directory, a file is needed: " + p)
		default:
			return p
		}
	}
}

func askDir(label, def string) string {
	for {
		var p string
		if def != "" {
			p = cleanPath(askDefault(label, def))
		} else {
			p = cleanPath(askRequired(label))
		}
		st, err := os.Stat(p)
		if err == nil && st.IsDir() {
			return p
		}
		errMsg("Not a directory: " + p)
	}
}

// askMultiline reads lines until a blank line (paste friendly).
func askMultiline(prompt string) string {
	fmt.Println(color("  [*] "+prompt+" — blank line to finish.", cDim))
	var lines []string
	for {
		fmt.Print(color("  │  ", cDim))
		l := readLine(currentCtx())
		if l == "" {
			if len(lines) > 0 {
				break
			}
			fmt.Println(color("  [!] Input required.", cOrange))
			continue
		}
		lines = append(lines, l)
	}
	return strings.Join(lines, "\n")
}

func menuChoice(options [][2]string, prompt string) string {
	for _, o := range options {
		fmt.Printf("  %s  %s\n", color("["+o[0]+"]", cGreen), color(o[1], cWhite))
	}
	fmt.Println()
	for {
		ch := strings.ToUpper(ask(prompt))
		for _, o := range options {
			if ch == strings.ToUpper(o[0]) {
				return o[0]
			}
		}
		errMsg("Invalid choice.")
	}
}

func pause() {
	fmt.Print(color("\n[↩] Press Enter to return...", cYellow))
	readLine(context.Background())
}

// handleErr reports an engine error. Cancellation unwinds the module.
func handleErr(err error) bool {
	if err == nil {
		return true
	}
	if errors.Is(err, context.Canceled) {
		panic(cancelSignal{})
	}
	fmt.Println()
	errMsg(err.Error())
	return false
}

func expandHome(p string) string {
	if p == "~" {
		return homeDir
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(homeDir, p[2:])
	}
	return p
}

var (
	homeDir     = userHome()
	configFile  = filepath.Join(homeDir, "."+strings.ToLower(appName)+".json")
	historyFile = filepath.Join(homeDir, "."+strings.ToLower(appName)+"_history.json")
	CFG         = defaultConfig()
)

func userHome() string {
	if h, err := os.UserHomeDir(); err == nil {
		return h
	}
	return "."
}

func loadConfig() {
	CFG = defaultConfig()
	if data, err := os.ReadFile(configFile); err == nil {
		_ = json.Unmarshal(data, &CFG)
	}
	CFG.sanitize()
	if CFG.MaxHistory < 10 {
		CFG.MaxHistory = 500
	}
	if strings.TrimSpace(CFG.SaveDir) == "" {
		CFG.SaveDir = filepath.Join(homeDir, "Documents")
	}
}

func saveConfig() error {
	data, _ := json.MarshalIndent(CFG, "", "  ")
	return os.WriteFile(configFile, data, 0o600)
}
