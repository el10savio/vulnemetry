package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"text/tabwriter"

	"github.com/el10savio/vulnemetry/e2e/linetable"
)

func main() {
	var (
		proxy   = flag.String("proxy", "", "module proxy base URL (defaults to $GOPROXY)")
		cache   = flag.String("cache", "", "module zip cache directory (defaults to the local module download cache)")
		verbose = flag.Bool("verbose", false, "list every name disagreement, not just the count")
	)
	flag.Usage = usage
	flag.Parse()

	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}

	rep, err := linetable.Verify(flag.Arg(0), &linetable.ProxyFetcher{Proxy: *proxy, CacheDir: *cache})
	if err != nil {
		fmt.Fprintf(os.Stderr, "linetable: %v\n", err)
		os.Exit(1)
	}

	if err := printReport(os.Stdout, rep, *verbose); err != nil {
		fmt.Fprintf(os.Stderr, "linetable: write report: %v\n", err)
		os.Exit(1)
	}

	if rep.Failed() {
		fmt.Fprintf(os.Stderr, "linetable: A4 does not hold for %s\n", rep.Binary)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr,
		"usage: linetable [flags] <binary>\n\n"+
			"Verifies assumption A4 (see docs/PROOF.md): every function's entry position\n"+
			"lands inside exactly one source declaration. Module source is fetched from the\n"+
			"proxy and verified against the checksum the BINARY recorded, so the source\n"+
			"parsed is cryptographically the source compiled.\n\n"+
			"Also reports the differential against the symbol-name path, which has no\n"+
			"ground truth of its own. A name disagreement is information, not a failure.\n\n"+
			"flags:\n")
	flag.PrintDefaults()
}

type printer struct {
	w   io.Writer
	err error
}

func (p *printer) printf(format string, a ...any) {
	if p.err != nil {
		return
	}
	_, p.err = fmt.Fprintf(p.w, format, a...)
}

func (p *printer) fail(err error) {
	if p.err == nil {
		p.err = err
	}
}

func printReport(w io.Writer, rep *linetable.Report, verbose bool) error {
	symbols, positioned, agreed := rep.Checked()
	p := &printer{w: w}

	p.printf("binary:      %s\n", rep.Binary)
	p.printf("main module: %s\n\n", rep.MainModule)

	printModuleTable(p, rep)

	p.printf("\n%d symbols checked across %d modules (%d out of scope: stdlib and main module)\n",
		symbols, len(rep.Modules), rep.OutOfScope)

	if rep.Failed() {
		printFailures(p, rep)
		return p.err
	}

	p.printf("A4 holds: all %d in-scope entry positions land inside exactly one declaration.\n", positioned)

	printNameDifferential(p, rep, positioned, agreed, verbose)

	return p.err
}

func printModuleTable(p *printer, rep *linetable.Report) {
	tw := tabwriter.NewWriter(p.w, 0, 0, 2, ' ', 0)
	table := &printer{w: tw}

	table.printf("MODULE\tSYMBOLS\tPOSITIONED\tNO DECL\tUNPOSITIONED\tNAMES AGREE\n")

	for _, m := range rep.Modules {
		name := m.Module.Path + "@" + m.Module.Version
		if m.Skipped != "" {
			table.printf("%s\t-\t-\t-\t-\tskipped: %s\n", name, m.Skipped)
			continue
		}

		table.printf("%s\t%d\t%d\t%d\t%d\t%d\n",
			name, m.Symbols, m.Positioned, len(m.NoDeclaration), len(m.Unpositioned), m.NameAgreed)
	}

	table.fail(tw.Flush())
	p.fail(table.err)
}

func printFailures(p *printer, rep *linetable.Report) {
	p.printf("\nA4 FAILED — entry positions landing outside every declaration:\n")

	for _, m := range rep.Modules {
		for _, f := range m.Unpositioned {
			p.printf("  %s\n    %s:%d — %s\n", f.Symbol, f.File, f.Line, f.Detail)
		}
	}
}

func printNameDifferential(p *printer, rep *linetable.Report, positioned, agreed int, verbose bool) {
	disagreements := positioned - agreed
	if disagreements == 0 {
		p.printf("The symbol-name path agrees on all of them.\n")
		return
	}

	pct := 100 * float64(agreed) / float64(positioned)
	p.printf("\nThe symbol-name path agrees on %d of %d (%.1f%%); %d disagree.\n",
		agreed, positioned, pct, disagreements)
	p.printf("These are not failures. They are the naming divergence measured against ground\n" +
		"truth: the position is what the source says, the name is what the compiler emitted.\n" +
		"v0 matches by name, so each one listed here is a symbol it would miss silently.\n")

	if !verbose {
		p.printf("Re-run with --verbose to list them.\n")
		return
	}

	for _, m := range rep.Modules {
		for _, f := range m.NameDisagree {
			p.printf("  %s:%d\n    source says: %s\n    symbol says: %s\n", f.File, f.Line, f.Expected, f.Got)
		}
	}
}
