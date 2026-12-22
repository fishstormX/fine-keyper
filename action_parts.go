package main

import (
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

type actionParts struct {
	Source string  `json:"source"`
	Script *string `json:"script,omitempty"`
}

// Only split top-level Python scripts that can be reassembled without
// changing their meaning. Keep unusual YAML (aliases, flow maps, etc.)
// editable as-is. Never open paths or run anything during editing.
func splitAction(source string) actionParts {
	original := actionParts{Source: source}
	a, err := parse(source)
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
		again, err := parse(job.Source)
		if err != nil || !reflect.DeepEqual(a, again) {
			return original
		}
		return actionParts{Source: meta, Script: &a.Script}
	}
	return original
}
