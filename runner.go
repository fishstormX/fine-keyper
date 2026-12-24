package main

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

//go:embed sdk/python/keyper.py
var sdk string
var errProgram = errors.New("action failed: check the approved program, inputs or runtime")

func cleanEnv() []string {
	env := []string{}
	if runtime.GOOS == "windows" {
		env = append(env, "SystemRoot="+os.Getenv("SystemRoot"))
	}
	return env
}
func prepare(c *exec.Cmd) (func(), error) {
	dir, err := os.MkdirTemp("", "keyper-run-")
	if err != nil {
		return nil, errProgram
	}
	c.Dir = dir
	c.Env = cleanEnv()
	c.Stderr = io.Discard
	c.WaitDelay = time.Second
	return func() { os.RemoveAll(dir) }, nil
}
func command(ctx context.Context, a Action, fields, inputs map[string]string) (any, error) {
	if len(inputs) > 0 {
		return nil, errors.New("fixed commands do not accept runtime arguments")
	}
	r := render{fields: fields}
	c := exec.CommandContext(ctx, a.Program, a.Args...)
	cleanup, err := prepare(c)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	for k, v := range a.Env {
		if strings.Contains(v, "{{") {
			return nil, errAction
		}
		c.Env = append(c.Env, k+"="+v)
	}
	if a.Stdin != "" {
		c.Stdin = strings.NewReader(r.expand(a.Stdin, false))
	}
	if r.err != nil {
		return nil, r.err
	}
	var b bounded
	c.Stdout = struct{ io.Writer }{&b}
	if c.Run() != nil || b.over {
		return nil, errProgram
	}
	if guarded(b.Bytes(), fields) != nil {
		return nil, errOutput
	}
	var decoded any
	if json.Unmarshal(b.Bytes(), &decoded) == nil && guardResult(decoded, fields) != nil {
		return nil, errOutput
	}
	return b.String(), nil
}

type bounded struct {
	bytes.Buffer
	over bool
}

func (b *bounded) Write(p []byte) (int, error) {
	if b.Len()+len(p) > maxOutput {
		b.over = true
		return len(p), nil
	}
	return b.Buffer.Write(p)
}
func pythonPath() string {
	names := []string{"python3", "python"}
	if runtime.GOOS == "windows" {
		names = []string{"python.exe", "python3.exe"}
	}
	for _, name := range names {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return ""
}
func python(ctx context.Context, a Action, fields, inputs map[string]string) (any, error) {
	if inputs == nil {
		inputs = map[string]string{}
	}
	job := map[string]any{"source": a.Script, "inputs": inputs}
	if len(a.Inject) > 0 {
		if _, exists := inputs["secrets"]; exists {
			return nil, errors.New("secrets is reserved for trusted Python actions")
		}
		selected := make(map[string]string, len(a.Inject))
		for _, name := range a.Inject {
			value, ok := fields[name]
			if !ok {
				return nil, errInput
			}
			selected[name] = value
		}
		job["secrets"] = selected
	}
	path := pythonPath()
	if path == "" {
		return nil, errors.New("install Python 3 for script actions")
	}
	c := exec.CommandContext(ctx, path, "-I", "-S", "-X", "utf8", "-c", sdk)
	cleanup, err := prepare(c)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	in, err := c.StdinPipe()
	if err != nil {
		return nil, errProgram
	}
	defer in.Close()
	out, err := c.StdoutPipe()
	if err != nil {
		return nil, errProgram
	}
	if c.Start() != nil {
		return nil, errProgram
	}
	defer func() {
		if c.ProcessState == nil {
			c.Process.Kill()
			c.Wait()
		}
	}()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			out.Close()
			in.Close()
		case <-done:
		}
	}()
	enc := json.NewEncoder(in)
	if enc.Encode(job) != nil {
		return nil, errProgram
	}
	scanner := bufio.NewScanner(out)
	scanner.Buffer(nil, maxOutput)
	for n := 0; n <= 20 && scanner.Scan(); n++ {
		var msg struct {
			Request map[string]any  `json:"request"`
			Result  json.RawMessage `json:"result"`
		}
		decoder := json.NewDecoder(bytes.NewReader(scanner.Bytes()))
		decoder.UseNumber()
		if decoder.Decode(&msg) != nil || decoder.Decode(new(any)) != io.EOF {
			return nil, errProgram
		}
		if msg.Result != nil {
			var result any
			if json.Unmarshal(msg.Result, &result) != nil {
				return nil, errProgram
			}
			in.Close()
			out.Close()
			if c.Wait() != nil {
				return nil, errProgram
			}
			if err := guardResult(result, fields); err != nil {
				return nil, err
			}
			return result, nil
		}
		if msg.Request == nil || n == 20 || len(a.Inject) > 0 {
			return nil, errProgram
		}
		// Only exact JSON placeholders can receive structured values.
		r := render{fields: fields, typed: msg.Request, inputs: map[string]string{}}
		for k, value := range msg.Request {
			switch v := value.(type) {
			case string:
				r.inputs[k] = v
			case json.Number:
				r.inputs[k] = v.String()
			case bool:
				r.inputs[k] = strconv.FormatBool(v)
			}
		}
		data, err := r.call(ctx, a)
		if err != nil {
			return nil, err
		}
		if enc.Encode(map[string]any{"result": data}) != nil {
			return nil, errProgram
		}
	}
	return nil, errProgram
}
