package auth

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// bypassesIn parses one Go source and lists every way it builds the OS
// keyring directly: calls to NewOSKeyring / NewBestEffortOSKeyring (bare or
// package-qualified), OSKeyring composite literals, and direct go-keyring use.
func bypassesIn(t *testing.T, filename string, src any) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, src, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", filename, err)
	}
	goKeyringName := ""
	for _, imp := range f.Imports {
		if strings.Trim(imp.Path.Value, `"`) == "github.com/zalando/go-keyring" {
			goKeyringName = "keyring"
			if imp.Name != nil {
				goKeyringName = imp.Name.Name
			}
		}
	}
	var out []string
	// calls and decls hold the identifiers that are a call target or a
	// declaration name; any other mention of a constructor is a function value
	// (`f := auth.NewOSKeyring`) that would build the OS keyring later.
	handled := map[ast.Node]bool{}
	isCtor := func(name string) bool { return name == "NewOSKeyring" || name == "NewBestEffortOSKeyring" }
	// osKeyringType reports whether e names the OSKeyring type (pointer or
	// package-qualified included).
	osKeyringType := func(e ast.Expr) bool {
		if st, ok := e.(*ast.StarExpr); ok {
			e = st.X
		}
		switch tt := e.(type) {
		case *ast.Ident:
			return tt.Name == "OSKeyring"
		case *ast.SelectorExpr:
			return tt.Sel.Name == "OSKeyring"
		}
		return false
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ValueSpec:
			// `var kb auth.OSKeyring` is a zero OS keyring that skips the selector.
			if x.Type != nil && osKeyringType(x.Type) {
				out = append(out, fset.Position(x.Pos()).String()+": OSKeyring variable")
			}
		case *ast.FuncDecl:
			handled[x.Name] = true
		case *ast.CallExpr:
			handled[x.Fun] = true
			if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "new" && len(x.Args) == 1 && osKeyringType(x.Args[0]) {
				out = append(out, fset.Position(x.Pos()).String()+": new(OSKeyring)")
			}
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
				handled[sel.Sel] = true
			}
			name := ""
			switch fn := x.Fun.(type) {
			case *ast.Ident:
				name = fn.Name
			case *ast.SelectorExpr:
				name = fn.Sel.Name
				if id, ok := fn.X.(*ast.Ident); ok && goKeyringName != "" && id.Name == goKeyringName {
					out = append(out, fset.Position(x.Pos()).String()+": go-keyring."+name)
				}
			}
			if name == "NewOSKeyring" || name == "NewBestEffortOSKeyring" {
				out = append(out, fset.Position(x.Pos()).String()+": "+name)
			}
		case *ast.SelectorExpr:
			if isCtor(x.Sel.Name) && !handled[x] {
				handled[x.Sel] = true
				out = append(out, fset.Position(x.Pos()).String()+": "+x.Sel.Name+" as a function value")
			}
		case *ast.Ident:
			if isCtor(x.Name) && !handled[x] {
				out = append(out, fset.Position(x.Pos()).String()+": "+x.Name+" as a function value")
			}
		case *ast.CompositeLit:
			var name string
			switch tt := x.Type.(type) {
			case *ast.Ident:
				name = tt.Name
			case *ast.SelectorExpr:
				name = tt.Sel.Name
			}
			if name == "OSKeyring" {
				out = append(out, fset.Position(x.Pos()).String()+": OSKeyring literal")
			}
		}
		return true
	})
	return out
}

func TestBypassScannerReportsPlantedBypasses(t *testing.T) {
	// Known-positive control: the scanner must see each bypass form.
	src := `package p
import (
	"github.com/zalando/go-keyring"
	"example/auth"
)
func f() {
	_ = auth.NewOSKeyring()
	_ = auth.NewBestEffortOSKeyring()
	_ = NewOSKeyring()
	_ = &auth.OSKeyring{}
	_, _ = keyring.Get("s", "k")
	g := auth.NewOSKeyring
	h := NewBestEffortOSKeyring
	_, _ = g, h
	var kb auth.OSKeyring
	p := new(auth.OSKeyring)
	_, _ = kb, p
}
`
	got := bypassesIn(t, "planted.go", src)
	if len(got) != 9 {
		t.Fatalf("scanner found %d of 9 planted bypasses: %v", len(got), got)
	}
	if clean := bypassesIn(t, "clean.go", "package p\nfunc f() { _ = auth.NewKeyring() }\n"); len(clean) != 0 {
		t.Fatalf("false positive: %v", clean)
	}
}

// TestNoProductionSiteBypassesTheKeyringSelector walks every non-test Go file
// of the module: only keyring.go (the selector and the OS backend) may build
// the OS keyring. Any other site would ignore GUM_KEYRING_BACKEND.
func TestNoProductionSiteBypassesTheKeyringSelector(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	root := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	allowed := filepath.Join(root, "internal", "auth", "keyring.go")
	var bad []string
	scanned := 0
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || path == allowed {
			return nil
		}
		scanned++
		bad = append(bad, bypassesIn(t, path, nil)...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned < 50 {
		t.Fatalf("scanned only %d production files: wrong root %s", scanned, root)
	}
	sort.Strings(bad)
	if len(bad) != 0 {
		t.Fatalf("production sites bypass the keyring selector (use auth.NewKeyring / NewBestEffortKeyring):\n%s", strings.Join(bad, "\n"))
	}
}
