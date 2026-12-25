package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/agyard/agsecret/internal/selfupdate"
)

func runWithUpdate(runner func(context.Context, selfupdate.Options) (selfupdate.Result, error), args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	o := &options{
		in:         strings.NewReader(""),
		out:        &out,
		errOut:     &errOut,
		selfUpdate: runner,
	}
	root := newRoot(o)
	root.SetArgs(args)
	cmd, err := root.ExecuteC()
	code := 1
	ex, isExit := errors.AsType[*exitError](err)
	switch {
	case err == nil:
		return 0, out.String(), errOut.String()
	case isExit:
		code, err = ex.code, ex.err
	case !o.started:
		code, err = 2, usageError(cmd, args, err)
	}
	if err != nil {
		errOut.WriteString("agsecret: " + safeText(err.Error()) + "\n")
	}
	return code, out.String(), errOut.String()
}

func TestUpdateCommandModesAndFlags(t *testing.T) {
	var gotOpts selfupdate.Options
	stub := func(_ context.Context, opts selfupdate.Options) (selfupdate.Result, error) {
		gotOpts = opts
		switch {
		case opts.CheckOnly:
			return selfupdate.Result{CurrentVersion: "v0.2.1", TargetVersion: "v0.3.0", UpdateAvailable: true}, nil
		case opts.Force || opts.TargetVersion != "":
			return selfupdate.Result{CurrentVersion: "v0.2.1", TargetVersion: "v0.3.0", UpdateAvailable: true, Updated: true, Executable: "/usr/local/bin/agsecret"}, nil
		default:
			return selfupdate.Result{CurrentVersion: "v0.3.0", TargetVersion: "v0.3.0"}, nil
		}
	}

	code, out, errOut := runWithUpdate(stub, "update", "--check")
	if code != 0 || errOut != "" || out != "Update available: v0.2.1 -> v0.3.0\n" || !gotOpts.CheckOnly || gotOpts.BaseURL != "" {
		t.Fatalf("update --check: code=%d out=%q err=%q opts=%+v", code, out, errOut, gotOpts)
	}

	code, out, errOut = runWithUpdate(stub, "upgrade", "--version", "v0.3.0", "--force", "--json")
	if code != 0 || errOut != "" || !gotOpts.Force || gotOpts.TargetVersion != "v0.3.0" {
		t.Fatalf("upgrade --json: code=%d out=%q err=%q opts=%+v", code, out, errOut, gotOpts)
	}
	var res selfupdate.Result
	if err := json.Unmarshal([]byte(out), &res); err != nil || !res.Updated || res.TargetVersion != "v0.3.0" {
		t.Fatalf("upgrade JSON decode: out=%q err=%v res=%+v", out, err, res)
	}

	code, out, errOut = runWithUpdate(stub, "update")
	if code != 0 || errOut != "" || out != "agsecret is already up to date (v0.3.0)\n" {
		t.Fatalf("up-to-date: code=%d out=%q err=%q", code, out, errOut)
	}

	// --source does not apply to update.
	code, out, errOut = runWithUpdate(stub, "update", "--source", "local")
	if code != 2 || out != "" || !strings.Contains(errOut, "--source applies only") {
		t.Fatalf("update --source: code=%d out=%q err=%q", code, out, errOut)
	}
}
