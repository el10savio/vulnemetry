package linetable

import (
	"debug/elf"
	"debug/gosym"
	"debug/macho"
	"fmt"
)

type Symbol struct {
	Name  string
	File  string
	Line  int
	Entry uint64
}

func Symbols(path string) ([]Symbol, error) {
	data, textStart, err := pclntab(path)
	if err != nil {
		return nil, err
	}

	lt := gosym.NewLineTable(data, textStart)
	tab, err := gosym.NewTable(nil, lt)
	if err != nil {
		return nil, fmt.Errorf("parse pclntab of %s: %w", path, err)
	}

	out := make([]Symbol, 0, len(tab.Funcs))
	for i := range tab.Funcs {
		fn := &tab.Funcs[i]
		file, line, _ := tab.PCToLine(fn.Entry)
		if file == "" || line == 0 {
			continue
		}
		out = append(out, Symbol{Name: fn.Name, File: file, Line: line, Entry: fn.Entry})
	}
	return out, nil
}

func pclntab(path string) ([]byte, uint64, error) {
	if f, err := elf.Open(path); err == nil {
		defer f.Close() //nolint:errcheck // read-only

		return elfPclntab(path, f)
	}

	if f, err := macho.Open(path); err == nil {
		defer f.Close() //nolint:errcheck // read-only

		return machoPclntab(path, f)
	}

	return nil, 0, fmt.Errorf("%s: not an ELF or Mach-O binary", path)
}

func elfPclntab(path string, f *elf.File) ([]byte, uint64, error) {
	sec := f.Section(".gopclntab")
	if sec == nil {
		return nil, 0, fmt.Errorf("%s: no .gopclntab section (not a Go binary, or stripped)", path)
	}

	data, err := sec.Data()
	if err != nil {
		return nil, 0, fmt.Errorf("read .gopclntab of %s: %w", path, err)
	}

	var textStart uint64
	if text := f.Section(".text"); text != nil {
		textStart = text.Addr
	}

	return data, textStart, nil
}

func machoPclntab(path string, f *macho.File) ([]byte, uint64, error) {
	sec := f.Section("__gopclntab")
	if sec == nil {
		return nil, 0, fmt.Errorf("%s: no __gopclntab section (not a Go binary, or stripped)", path)
	}

	data, err := sec.Data()
	if err != nil {
		return nil, 0, fmt.Errorf("read __gopclntab of %s: %w", path, err)
	}

	var textStart uint64
	if text := f.Section("__text"); text != nil {
		textStart = text.Addr
	}

	return data, textStart, nil
}
