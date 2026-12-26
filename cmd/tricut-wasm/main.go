//go:build js && wasm

package main

import (
	"encoding/json"
	"fmt"
	"syscall/js"

	"github.com/S3096/tricut/internal/compliance"
	"github.com/S3096/tricut/internal/redteam"
	"github.com/S3096/tricut/internal/scanner"
	"github.com/S3096/tricut/internal/version"
)

type wasmEnvelope struct {
	OK         bool              `json:"ok"`
	Error      string            `json:"error,omitempty"`
	Result     any               `json:"result,omitempty"`
	Compliance compliance.Report `json:"compliance,omitempty"`
}

func scanJS(_ js.Value, args []js.Value) (ret any) {
	defer func() {
		if r := recover(); r != nil {
			b, _ := json.Marshal(wasmEnvelope{OK: false, Error: fmt.Sprintf("wasm scan panic: %v", r)})
			ret = string(b)
		}
	}()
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

func redTeamRunJS(_ js.Value, _ []js.Value) (ret any) {
	defer func() {
		if r := recover(); r != nil {
			out, _ := json.Marshal(map[string]any{"ok": false, "error": fmt.Sprintf("wasm redteam panic: %v", r)})
			ret = string(out)
		}
	}()
	rep := redteam.Run()
	rep.EngineRuntime = "go-wasm (in-browser)"
	b, err := json.Marshal(rep)
	if err != nil {
		out, _ := json.Marshal(map[string]any{"ok": false, "error": err.Error()})
		return string(out)
	}
	return string(b)
}

func inspectFrameJS(_ js.Value, args []js.Value) (ret any) {
	defer func() {
		if r := recover(); r != nil {
			b, _ := json.Marshal(redteam.InspectResult{OK: false, Error: fmt.Sprintf("wasm inspect panic: %v", r)})
			ret = string(b)
		}
	}()
	if len(args) < 1 {
		b, _ := json.Marshal(redteam.InspectResult{OK: false, Error: "expected JSON InspectRequest"})
		return string(b)
	}
	var req redteam.InspectRequest
	if err := json.Unmarshal([]byte(args[0].String()), &req); err != nil {
		b, _ := json.Marshal(redteam.InspectResult{OK: false, Error: "invalid InspectRequest JSON: " + err.Error()})
		return string(b)
	}
	res := redteam.InspectFrame(req)
	res.Engine = "tricut-go-wasm v" + version.Version
	b, _ := json.Marshal(res)
	return string(b)
}

func versionJS(_ js.Value, _ []js.Value) any {
	return version.Version
}

func main() {
	js.Global().Set("tricutScan", js.FuncOf(scanJS))
	js.Global().Set("tricutRedTeamRun", js.FuncOf(redTeamRunJS))
	js.Global().Set("tricutInspectFrame", js.FuncOf(inspectFrameJS))
	js.Global().Set("tricutVersion", js.FuncOf(versionJS))
	select {}
}
