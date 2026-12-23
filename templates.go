package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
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
	return fmt.Sprintf("%x", sha256.Sum256([]byte(source)))
}

func describeAction(source string) actionDetails {
	// Keep templates editable if a program path is for a different OS.
	a, _ := parse(source)
	target := a.URL
	if a.Type == "command" {
		target = a.Program
	}
	return actionDetails{Description: a.Description, Action: a.Name, Type: a.Type, Method: a.Method, Target: target, Credential: a.Credential, Plaintext: a.plaintext()}
}

func (s *State) templateCatalog() map[string]templateView {
	base := templates()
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
	if !validName.MatchString(j.Name) {
		return invalid
	}
	original := templates()[j.Name]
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
			return forbidden
		}
		delete(s.Templates, j.Name)
		if original != "" {
			s.record("template.restore", j.Name)
		} else {
			s.record(j.Op, j.Name)
		}
	default:
		return forbidden
	}
	return nil
}
