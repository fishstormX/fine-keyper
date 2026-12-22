// Run with osascript -l JavaScript. Only the fixed program is executable.
// Review text and input labels arrive as data on stdin.
ObjC.import("AppKit")
function run() {
    const data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile
    const req = JSON.parse(ObjC.unwrap($.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding)))
    const app = $.NSApplication.sharedApplication
    app.setActivationPolicy($.NSApplicationActivationPolicyAccessory)
    const alert = $.NSAlert.alloc.init
    alert.messageText = "Fine Keyper"
    const inputs = []
    if (req.review) {
        alert.informativeText = "Check this HTTPS request before granting access."
        const pane = $.NSScrollView.alloc.initWithFrame($.NSMakeRect(0,0,540,340))
        pane.hasVerticalScroller = true
        const text = $.NSTextView.alloc.initWithFrame($.NSMakeRect(0,0,515,340))
        text.editable = false
        text.verticallyResizable = true
        text.textContainer.widthTracksTextView = true
        text.string = req.review
        pane.documentView = text
        alert.accessoryView = pane
        alert.addButtonWithTitle("Later")
        alert.addButtonWithTitle("Reject")
        alert.addButtonWithTitle("Approve")
    } else {
        alert.informativeText = req.prompt
        const pane = $.NSView.alloc.initWithFrame($.NSMakeRect(0,0,360,req.confirm ? 72 : 32))
        const labels = req.confirm ? ["New vault password", "Confirm password"] : ["Hidden input"]
        labels.forEach(function(label, i) {
            const field = $.NSSecureTextField.alloc.initWithFrame($.NSMakeRect(0,(labels.length-i-1)*38,360,28))
            field.placeholderString = label
            pane.addSubview(field)
            inputs.push(field)
        })
        if (req.confirm) inputs[0].nextKeyView = inputs[1]
        alert.accessoryView = pane
        alert.addButtonWithTitle("OK")
        alert.addButtonWithTitle("Cancel")
        alert.window.initialFirstResponder = inputs[0]
    }
    alert.buttons.objectAtIndex(req.review ? 0 : 1).keyEquivalent = "\u001b"
    app.activateIgnoringOtherApps(true)
    const button = Number(alert.runModal)
    if (req.review) return JSON.stringify({choice:button===1002 ? "approve" : button===1001 ? "reject" : "later"})
    if (button!==1000) return JSON.stringify({choice:"cancel"})
    return JSON.stringify({choice:"input", values:inputs.map(function(field){return ObjC.unwrap(field.stringValue)})})
}
