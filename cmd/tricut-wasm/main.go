//go:build js && wasm

package main

import (
	"encoding/json"
	"syscall/js"

	"github.com/S3096/tricut/internal/compliance"
	"github.com/S3096/tricut/internal/scanner"
	"github.com/S3096/tricut/internal/version"
)

type wasmEnvelope struct {
	OK         bool              `json:"ok"`
	Error      string            `json:"error,omitempty"`
	Result     any               `json:"result,omitempty"`
	Compliance compliance.Report `json:"compliance,omitempty"`
}

func scanJS(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		b, _ := json.Marshal(wasmEnvelope{OK: false, Error: "expected JSON array of {path, content} virtual files"})
		return string(b)
	}
	var files []scanner.VirtualFile
	if err := json.Unmarshal([]byte(args[0].String()), &files); err != nil {
		b, _ := json.Marshal(wasmEnvelope{OK: false, Error: "invalid files JSON: " + err.Error()})
		return string(b)
	}
	res, err := scanner.RunInMemory(files)
	if err != nil {
		b, _ := json.Marshal(wasmEnvelope{OK: false, Error: err.Error()})
		return string(b)
	}
	comp := compliance.Evaluate(res, "all")
	b, _ := json.Marshal(wasmEnvelope{
		OK:         true,
		Result:     res,
		Compliance: comp,
	})
	return string(b)
}

func versionJS(_ js.Value, _ []js.Value) any {
	return version.Version
}

func main() {
	js.Global().Set("tricutScan", js.FuncOf(scanJS))
	js.Global().Set("tricutVersion", js.FuncOf(versionJS))
	select {}
}
