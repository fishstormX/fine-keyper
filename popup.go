package main

import (
	"context"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// Only the reviewer's explicit watch process can display approval dialogs.
// Send untrusted display text as stdin, never as executable source.
func systemPrompt(message string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.CommandContext(ctx, "/usr/bin/osascript", "-l", "JavaScript", "-e", `
ObjC.import("Foundation")
const app=Application.currentApplication()
app.includeStandardAdditions=true
const data=$.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile
const text=ObjC.unwrap($.NSString.alloc.initWithDataEncoding(data,$.NSUTF8StringEncoding))
app.displayDialog(text,{withTitle:"Fine Keyper · Review request",buttons:["Reject","Later","Approve"],defaultButton:"Later"}).buttonReturned
`)
	case "linux":
		cmd = exec.CommandContext(ctx, "zenity", "--text-info", "--title=Fine Keyper · Review request", "--width=680", "--height=600", "--checkbox=I reviewed this operation", "--ok-label=Approve", "--cancel-label=Later", "--extra-button=Reject")
	case "windows":
		cmd = exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", `
Add-Type -AssemblyName System.Windows.Forms
[Console]::InputEncoding=[Text.Encoding]::UTF8
$r=[Windows.Forms.MessageBox]::Show([Console]::In.ReadToEnd(),'Fine Keyper - Approve request?','YesNoCancel','Warning','Button3')
switch ($r) { Yes {'Approve'} No {'Reject'} default {'Later'} }
`)
	default:
		return "terminal"
	}
	cmd.Stdin = strings.NewReader(message)
	out, err := cmd.Output()
	answer := strings.TrimSpace(string(out))
	if answer == "Reject" {
		return "reject"
	}
	if err != nil {
		return "terminal"
	}
	if answer == "Approve" || runtime.GOOS == "linux" && answer == "" {
		return "approve"
	}
	return "later"
}
