package keyper

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"golang.org/x/term"

	"github.com/fishstormX/fine-keyper/i18n"
	"github.com/fishstormX/fine-keyper/internal/action"
	"github.com/fishstormX/fine-keyper/internal/identity"
	"github.com/fishstormX/fine-keyper/providers"
)

func manageAction(v *Vault, a []string) (any, error) {
	op, n := arg(a, 0), arg(a, 1)
	p, err := v.input("Vault password", false)
	if err != nil {
		return nil, err
	}
	keys, err := v.auth(p)
	if err != nil {
		return nil, err
	}
	defer clear(keys)
	if err := v.drain(keys[:32]); err != nil {
		return nil, err
	}
	s, _, err := v.read(keys[:32])
	if err != nil {
		return nil, err
	}
	j := Job{Op: "action." + op, Name: n}
	switch op {
	case "import":
		var approve bool
		j, approve, err = importOptions(a[1:], false)
		if err != nil {
			return nil, err
		}
		if approve {
			j.Op = "action.import"
			j.Previous = s.Actions[j.Name]
			review, err := s.review(j.Name, j.Source)
			if err != nil {
				return nil, fmt.Errorf("nothing imported: %w", err)
			}
			if err = confirmReview(&j, review, os.Stdin, os.Stderr); err != nil {
				return nil, err
			}
		}
	case "create", "edit":
		if !identity.ValidName(n) {
			return nil, identity.ErrInvalidName
		}
		b, exists := s.Actions[n]
		if exists != (op == "edit") {
			return nil, errors.New("check action name or use edit")
		}
		src := b.Source
		if op == "create" {
			template := flag(a, "template", "github")
			src = providers.Templates()[template]
			if src == "" {
				return nil, action.ErrInvalid
			}
			credential := flag(a, "credential", template)
			if !identity.ValidName(credential) {
				return nil, identity.ErrInvalidName
			}
			src = strings.Replace(src, template+".example", n, 1)
			src = strings.Replace(src, "credential: "+template, "credential: "+credential, 1)
		}
		f, err := os.CreateTemp("", "keyper-*.yaml")
		if err != nil {
			return nil, err
		}
		defer os.Remove(f.Name())
		_, err = f.WriteString(src)
		f.Close()
		if err != nil {
			return nil, err
		}
		ed := os.Getenv("EDITOR")
		if ed == "" {
			ed = "vi"
			if runtime.GOOS == "windows" {
				ed = "notepad.exe"
			}
		}
		cmd := exec.Command(ed, f.Name())
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stderr
		cmd.Stderr = os.Stderr
		if err = cmd.Run(); err != nil {
			return nil, err
		}
		j.Source, err = readAction(f.Name())
		if err != nil {
			return nil, err
		}
		j.Op = "action.save"
	case "approve", "test", "enable":
		b, ok := s.Actions[n]
		if !ok {
			return nil, action.ErrInvalid
		}
		r, err := s.review(n, b.Source)
		if err != nil {
			return nil, err
		}
		if op == "test" {
			return map[string]any{"valid": true, "approved": s.approved(n, b), "digest": r.Digest, "inject": r.Inject}, nil
		}
		j.Op = "action.approve"
		j.passwordVerified = true
		j.AllowPlaintext = has(a[2:], "--allow-plaintext")
		if err = confirmReview(&j, r, os.Stdin, os.Stderr); err != nil {
			return nil, err
		}
	case "disable", "delete":
	default:
		return nil, action.ErrInvalid
	}
	return v.admin(j, keys)
}

func importOptions(args []string, request bool) (Job, bool, error) {
	var approve, allow bool
	var file, script string
	for i := 0; i < len(args); i++ {
		switch {
		case !request && args[i] == "--approve" && !approve:
			approve = true
		case !request && args[i] == "--allow-plaintext" && !allow:
			allow = true
		case args[i] == "--script" && script == "" && i+1 < len(args):
			i++
			script = args[i]
			if script == "" || strings.HasPrefix(script, "--") {
				return Job{}, false, action.ErrInvalid
			}
		case !strings.HasPrefix(args[i], "-") && file == "":
			file = args[i]
		default:
			return Job{}, false, errors.New("invalid action options; see keyper --help")
		}
	}
	if file == "" || allow && !approve {
		return Job{}, false, errors.New("provide an action file; --allow-plaintext requires --approve")
	}
	files := []string{file}
	if script != "" {
		files = append(files, "--script", script)
	}
	j, err := importAction(files)
	j.AllowPlaintext = allow
	return j, approve, err
}

func confirmReview(j *Job, r Review, in io.Reader, out io.Writer) error {
	if f, ok := in.(*os.File); ok && !term.IsTerminal(int(f.Fd())) {
		return errors.New("approval requires an interactive terminal")
	}
	fmt.Fprintf(out, "%s %s (%s) • %s\n%s\n", i18n.T("Review action"), j.Name, r.Type, r.Digest, r.Source)
	if r.Type == "python" {
		fmt.Fprintln(out, i18n.T("Python executes as your OS account. Review the full script."))
	}
	if len(r.Inject) > 0 {
		fmt.Fprintf(out, "%s [%s]\n", i18n.T("This Python script can store or send these plaintext fields anywhere."), strings.Join(r.Inject, ", "))
		if !j.AllowPlaintext {
			return errors.New("review the script, then approve with --allow-plaintext to grant access")
		}
	}
	strict := r.Type != "http" || len(r.Inject) > 0
	if strict {
		fmt.Fprint(out, i18n.T("Type the exact action name to approve")+": ")
	} else {
		fmt.Fprint(out, i18n.T("Review destination and data. Approve? [Y/n]")+" ")
	}
	line, err := bufio.NewReader(in).ReadString('\n')
	answer := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if err != nil || strict && answer != j.Name || !strict && answer != "" && !strings.EqualFold(answer, "y") {
		return errors.New("cancelled; no changes saved")
	}
	j.Digest, j.Updated, j.Confirm = r.Digest, r.Updated, answer
	return nil
}
