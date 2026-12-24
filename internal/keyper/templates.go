package keyper

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/fishstormX/fine-keyper/internal/action"
	"github.com/fishstormX/fine-keyper/internal/identity"
	"github.com/fishstormX/fine-keyper/providers"
)

// The dashboard stores only local overrides and new templates. A template is
// never a Binding: using it copies its source into a separate action draft.
type templateView struct {
	Source  string `json:"source"`
	Builtin bool   `json:"builtin"`
	Custom  bool   `json:"custom"`
	Digest  string `json:"digest"`
	actionDetails
}

type actionDetails struct {
	Description string `json:"description"`
	Action      string `json:"action"`
	Type        string `json:"type"`
	Method      string `json:"method"`
	Target      string `json:"target"`
	Credential  string `json:"credential"`
	Plaintext   bool   `json:"plaintext"`
}

func templateDigest(source string) string {
	if source == "" {
		return ""
	}
	return sourceDigest(source)
}

func sourceDigest(source string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(source)))
}

func describeAction(source string) actionDetails {
	// Keep templates editable if a program path is for a different OS.
	a, _ := action.Parse(source)
	target := a.URL
	if a.Type == "command" {
		target = a.Program
	}
	return actionDetails{Description: a.Description, Action: a.Name, Type: a.Type, Method: a.Method, Target: target, Credential: a.Credential, Plaintext: a.Plaintext()}
}

func (s *State) templateCatalog() map[string]templateView {
	base := providers.Templates()
	out := make(map[string]templateView)
	add := func(name, source string, custom bool) {
		out[name] = templateView{Source: source, Builtin: base[name] != "", Custom: custom, Digest: templateDigest(source), actionDetails: describeAction(source)}
	}
	for name, source := range base {
		add(name, source, false)
	}
	for name, source := range s.Templates {
		add(name, source, true)
	}
	return out
}

func (s *State) editTemplate(j Job) error {
	if !identity.ValidName(j.Name) {
		return identity.ErrInvalidName
	}
	original := providers.Templates()[j.Name]
	current, custom := s.Templates[j.Name]
	if !custom {
		current = original
	}
	if j.Digest != templateDigest(current) {
		return errors.New("Template already exists or changed. Choose another name or reopen the editor.")
	}
	switch j.Op {
	case "template.save":
		draft, err := composeAction(j.Source, j.Script)
		if err != nil {
			return err
		}
		if s.Templates == nil {
			s.Templates = make(map[string]string)
		}
		if draft.Source == original {
			delete(s.Templates, j.Name)
		} else {
			s.Templates[j.Name] = draft.Source
		}
		s.record(j.Op, j.Name)
	case "template.delete":
		if !custom {
			return identity.ErrForbidden
		}
		delete(s.Templates, j.Name)
		if original != "" {
			s.record("template.restore", j.Name)
		} else {
			s.record(j.Op, j.Name)
		}
	default:
		return identity.ErrForbidden
	}
	return nil
}

type actionParts struct {
	Source string  `json:"source"`
	Script *string `json:"script,omitempty"`
}

// Only split top-level Python scripts that can be reassembled without
// changing their meaning. Keep unusual YAML (aliases, flow maps, etc.)
// editable as-is. Never open paths or run anything during editing.
func splitAction(source string) actionParts {
	original := actionParts{Source: source}
	a, err := action.Parse(source)
	if err != nil || a.Type != "python" || a.Script == "" {
		return original
	}
	var doc yaml.Node
	if yaml.Unmarshal([]byte(source), &doc) != nil || len(doc.Content) != 1 {
		return original
	}
	mapping := doc.Content[0]
	if mapping.Kind != yaml.MappingNode || mapping.Style&yaml.FlowStyle != 0 {
		return original
	}
	lines := strings.SplitAfter(source, "\n")
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		key := mapping.Content[i]
		if key.Value != "script" || key.Column != 1 {
			continue
		}
		end := len(lines)
		if i+2 < len(mapping.Content) {
			end = mapping.Content[i+2].Line - 1
		}
		if key.Line < 1 || key.Line > end || end > len(lines) {
			return original
		}
		// A top-level comment following a block scalar belongs to the
		// template. Preserve it even when script is the last field.
		for j := key.Line; j < end; j++ {
			if strings.HasPrefix(lines[j], "#") {
				end = j
				break
			}
		}
		meta := strings.Join(lines[:key.Line-1], "") + strings.Join(lines[end:], "")
		// Strip only the separator added by composeAction so that another
		// edit of a two-file import produces the same bytes.
		if end == len(lines) && strings.HasPrefix(lines[key.Line-1], "script: |2\n") {
			meta = strings.TrimSuffix(meta, "\n")
		}
		job, err := composeAction(meta, &a.Script)
		if err != nil {
			return original
		}
		again, err := action.Parse(job.Source)
		if err != nil || !reflect.DeepEqual(a, again) {
			return original
		}
		return actionParts{Source: meta, Script: &a.Script}
	}
	return original
}

func readAction(file string) (string, error) {
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 256<<10+1))
	if len(b) > 256<<10 {
		return "", errors.New("action file exceeds 256 KiB")
	}
	return string(b), err
}

// Import Python as a literal in the reviewed action. No live file reference
// survives import, so execution and approval always use the same snapshot.
func importAction(args []string) (Job, error) {
	if len(args) != 1 && (len(args) != 3 || args[1] != "--script" || args[2] == "") {
		return Job{}, errors.New("usage: keyper action import FILE [--script FILE.py] [--approve [--allow-plaintext]]")
	}
	source, err := readAction(args[0])
	if err != nil {
		return Job{}, err
	}
	if len(args) == 1 {
		return composeAction(source, nil)
	}
	script, err := readAction(args[2])
	if err != nil {
		return Job{}, err
	}
	return composeAction(source, &script)
}

func composeAction(source string, python *string) (Job, error) {
	var script string
	if python != nil {
		script = *python
		script = strings.ReplaceAll(strings.TrimPrefix(script, "\ufeff"), "\r\n", "\n")
		if strings.TrimSpace(script) == "" {
			return Job{}, errors.New("empty Python script")
		}
		script = strings.TrimRight(script, "\n") + "\n"
		indented := strings.ReplaceAll(strings.TrimSuffix(script, "\n"), "\n", "\n  ")
		source += "\nscript: |2\n  " + indented + "\n"
	}
	x, err := action.Parse(source)
	if err != nil {
		return Job{}, err
	}
	if script != "" && (x.Type != "python" || x.Script != script) {
		return Job{}, errors.New("--script requires a Python template without an inline script")
	}
	return Job{Op: "action.save", Name: x.Name, Source: source}, nil
}
