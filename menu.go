package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

type setting struct {
	label string
	value func() string
	edit  func()
}

func onOff(b bool) string {
	if b {
		return color("on", cGreen)
	}
	return color("off", cRed)
}

func moduleSettings(ctx context.Context) {
	for {
		printHeader("Settings")
		section("Current values  —  " + configFile)
		items := append(toolSettings(), []setting{
			{"Save directory", func() string { return CFG.SaveDir }, func() {
				d := cleanPath(askDefault("Save directory", CFG.SaveDir))
				if err := os.MkdirAll(d, 0o755); err != nil {
					errMsg("Cannot create directory: " + err.Error())
					return
				}
				abs, _ := filepath.Abs(d)
				CFG.SaveDir = abs
				infoMsg("Resolved: " + abs)
			}},
			{"Clipboard prompt", func() string { return onOff(CFG.Clipboard) }, func() { CFG.Clipboard = !CFG.Clipboard }},
			{"Max history entries", func() string { return strconv.Itoa(CFG.MaxHistory) }, func() {
				CFG.MaxHistory = askInt("Max history entries", CFG.MaxHistory, 10, 100000)
			}},
			{"UTC timestamps", func() string { return onOff(CFG.UTC) }, func() { CFG.UTC = !CFG.UTC }},
		}...)
		keys := "123456789ABCDEFGIJKLMNOPQTUVWYZ"
		for i, it := range items {
			fmt.Printf("  %s  %s %s\n", color("["+string(keys[i])+"]", cGreen), color(padRight(it.label, 24), cWhite), color(trunc(stripANSI(it.value()), 44), cCyan))
		}
		fmt.Printf("  %s  %s\n", color("[R]", cOrange), color("Reset to defaults", cWhite))
		fmt.Printf("  %s  %s\n", color("[0]", cRed), color("Back", cWhite))
		fmt.Println()
		ch := strings.ToUpper(ask("Setting to change"))
		if ch == "0" || ch == "" {
			return
		}
		changed := false
		if ch == "R" {
			if askYN("Reset every setting to its default?", false) {
				CFG = defaultConfig()
				changed = true
			}
		} else if i := strings.Index(keys, ch); i >= 0 && len(ch) == 1 && i < len(items) {
			items[i].edit()
			changed = true
		} else {
			errMsg("Invalid choice.")
		}
		if changed {
			CFG.sanitize()
			if err := saveConfig(); err != nil {
				errMsg("Could not save settings: " + err.Error())
			} else {
				okMsg("Saved.")
			}
		}
		time.Sleep(600 * time.Millisecond)
		clearScreen()
	}
}

type helpBox struct{ inner int }

func (h helpBox) Line(content string) {
	if visLen(content) > h.inner {
		content = trunc(stripANSI(content), h.inner)
	}
	fmt.Println(color("║", cCyan) + padRight(content, h.inner) + color("║", cCyan))
}

func (h helpBox) Sep() { fmt.Println(color("╠"+strings.Repeat("═", h.inner)+"╣", cCyan)) }

func (h helpBox) Hdr(t string) { h.Line(color(" ◈  "+t, cBold+cWhite)); h.Line("") }

func (h helpBox) Row(t string) { h.Line(color("  "+t, cDim)) }

func (h helpBox) End() { h.Line(""); h.Sep() }

func (h helpBox) Rows(t ...string) {
	for _, s := range t {
		h.Row(s)
	}
}

func showHelp(ctx context.Context) {
	w := min(terminalWidth(), 78)
	h := helpBox{inner: w - 2}
	fmt.Println()
	fmt.Println(color("╔"+strings.Repeat("═", h.inner)+"╗", cCyan))
	h.Line(color(fmt.Sprintf("  %s v%s  ─  %s", appName, appVersion, appTagline), cBold+cCyan))
	h.Line(color(fmt.Sprintf("  %s   │   %s", appAuthor, appWebsite), cDim))
	h.Sep()
	h.Hdr("MODULES")
	for _, m := range menuItems {
		if m.fn == nil {
			continue
		}
		d := ""
		if m.desc != "" {
			d = color("─ "+m.desc, cDim)
		}
		h.Line(fmt.Sprintf("  %s  %s %s", color("["+m.key+"]", m.clr), color(m.label, cWhite+cBold), d))
	}
	h.End()
	toolHelp(h)
	h.Hdr("SAVE RESULTS")
	h.Rows("After each operation you can save the report as TXT or JSON to:",
		"  [1] Default save directory (see Settings)",
		"  [2] Current working directory",
		"  [3] Home directory",
		"  [4] Any custom path you type",
		"You can also copy the result to the clipboard.",
		"Ctrl+C cancels a running operation and returns to the menu.")
	h.End()
	h.Hdr("FILES")
	h.Rows("History : "+historyFile, "Config  : "+configFile)
	h.Line("")
	fmt.Println(color("╚"+strings.Repeat("═", h.inner)+"╝", cCyan))
	fmt.Println()
}

type menuItem struct {
	key, clr, label, desc string
	fn                    func(context.Context)
}

func runModule(fn func(context.Context)) {
	ctx := beginOp()
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				restoreTerminal()
				switch rec.(type) {
				case cancelSignal:
					fmt.Println()
					warnMsg("Operation cancelled.")
				case eofSignal:
					panic(rec)
				default:
					fmt.Println()
					errMsg(fmt.Sprintf("Unexpected error: %v", rec))
					fmt.Println(color(string(debug.Stack()), cDim))
				}
			}
		}()
		fn(ctx)
	}()
	endOp()
	pause()
}

func mainMenu() {
	for {
		clearScreen()
		banner()
		lw := 0
		for _, m := range menuItems {
			lw = max(lw, visLen(m.label))
		}
		for _, m := range menuItems {
			d := ""
			if m.desc != "" {
				d = color("─ "+m.desc, cDim)
			}
			fmt.Printf("  %s  %s %s\n", color("["+m.key+"]", m.clr), color(padRight(m.label, lw), cWhite), d)
		}
		fmt.Println()
		fmt.Println(color(strings.Repeat("─", lineWidth()), cCyan))
		fmt.Print(color("[»] Select option: ", cYellow))
		choice := strings.ToUpper(strings.TrimSpace(readLine(context.Background())))
		if choice == "X" || choice == "Q" || choice == "EXIT" {
			fmt.Println(color("\n  [✔] Goodbye! — "+appWebsite+"\n", cGreen))
			return
		}
		var fn func(context.Context)
		for _, m := range menuItems {
			if m.key == choice {
				fn = m.fn
			}
		}
		if fn == nil {
			if choice != "" {
				errMsg(fmt.Sprintf("Unknown option '%s'. Type ? for help.", choice))
				time.Sleep(time.Second)
			}
			continue
		}
		clearScreen()
		runModule(fn)
	}
}

// parseArgs parses flags placed anywhere on the command line (Go's flag
// package stops at the first positional value) and returns the positionals.
// Everything after a literal "--" is positional.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var tail []string
	for i, a := range args {
		if a == "--" {
			args, tail = args[:i], args[i+1:]
			break
		}
	}
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
	return append(pos, tail...), nil
}

func cliFail(msg string) int {
	fmt.Fprintln(os.Stderr, color("[✘] ", cRed+cBold)+msg)
	fmt.Fprintln(os.Stderr, color("    Run '"+appName+" --help' for usage.", cDim))
	return 2
}

// cliFinish prints a report (text or JSON), logs it and optionally saves it.
func cliFinish(r *Report, err error, jsonOut bool, saveFile string) int {
	restoreTerminal()
	if err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, color("\n[!] Cancelled.", cOrange))
			return 130
		}
		fmt.Fprintln(os.Stderr, color("[✘] ", cRed+cBold)+err.Error())
		return 1
	}
	if r == nil {
		return 0
	}
	if jsonOut {
		fmt.Println(r.JSON())
	} else if !r.SkipPrint {
		r.Print()
		fmt.Println()
	}
	logResult(r.Test, r.Target, r.Summary())
	if saveFile != "" {
		content := r.export(formatFromExt(saveFile))
		target := cleanPath(saveFile)
		err := os.MkdirAll(filepath.Dir(target), 0o755)
		if err == nil {
			err = os.WriteFile(target, []byte(content), 0o644)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, color("[✘] ", cRed+cBold)+"save failed: "+err.Error())
			return 1
		}
		if !jsonOut {
			okMsg("Saved → " + color(target, cCyan))
		}
	}
	if r.exitCode != 0 {
		return r.exitCode
	}
	return 0
}

type cliUsageWriter struct{}

func (cliUsageWriter) Title() {
	fmt.Println(color(fmt.Sprintf("%s v%s — %s", appName, appVersion, appTagline), cCyan+cBold))
	fmt.Println(color(appAuthor+"  │  "+appWebsite, cDim))
	fmt.Println()
}

func (cliUsageWriter) H(s string) { fmt.Println(); fmt.Println(color(s, cYellow+cBold)) }

func (cliUsageWriter) F(flag, desc string) {
	fmt.Printf("  %s %s\n", color(padRight(flag, 30), cGreen), color(desc, cWhite))
}

func (cliUsageWriter) E(s string) { fmt.Println("  " + color(s, cDim)) }

func (cliUsageWriter) P(s string) { fmt.Println(s) }

func main() {
	loadConfig()
	if len(os.Args) > 1 {
		os.Exit(cliMain(os.Args[1:]))
	}
	installSignals()
	defer restoreTerminal()
	defer func() {
		if rec := recover(); rec != nil {
			if _, ok := rec.(eofSignal); ok {
				fmt.Println(color("\n\n  [✔] Goodbye! — "+appWebsite+"\n", cGreen))
				return
			}
			restoreTerminal()
			fmt.Println(color(fmt.Sprintf("\n  [✘] Fatal error: %v", rec), cRed))
			fmt.Println(string(debug.Stack()))
			os.Exit(1)
		}
	}()
	mainMenu()
}
