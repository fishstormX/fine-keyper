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
    if (req.icon) {
        const icon = $.NSImage.alloc.initWithData($(req.icon).dataUsingEncoding($.NSUTF8StringEncoding))
        if (icon && icon.isValid) alert.icon = icon
    }
    const t = req.labels
    const inputs = []
    let controller
    if (req.review) {
        alert.messageText = "Fine Keyper · " + req.title
        alert.informativeText = req.summary
        alert.addButtonWithTitle(t.Later)
        alert.addButtonWithTitle(t.Reject)
        alert.addButtonWithTitle(t.Approve)
        const toggle = $.NSButton.alloc.initWithFrame($.NSMakeRect(0,0,200,26))
        toggle.bordered = false
        toggle.alignment = $.NSTextAlignmentLeft
        const pane = $.NSScrollView.alloc.initWithFrame($.NSMakeRect(0,0,460,220))
        pane.hasVerticalScroller = true
        pane.borderType = $.NSBezelBorder
        const text = $.NSTextView.alloc.initWithFrame($.NSMakeRect(0,0,435,220))
        text.editable = false
        text.verticallyResizable = true
        text.textContainer.widthTracksTextView = true
        text.font = $.NSFont.userFixedPitchFontOfSize(11)
        text.string = req.review
        pane.documentView = text
        let expanded = false
        function layout() {
            const view = $.NSView.alloc.initWithFrame($.NSMakeRect(0,0,expanded ? 460 : 335,expanded ? 250 : 26))
            toggle.title = expanded ? "▾ " + t["Hide details"] : "▸ " + t.Details
            toggle.setFrameOrigin($.NSMakePoint(0, expanded ? 224 : 0))
            view.addSubview(toggle)
            if (expanded) view.addSubview(pane)
            alert.accessoryView = view
            alert.layout
        }
        ObjC.registerSubclass({
            name: "KeyperDisclosure",
            methods: {
                "toggle:": {types:["void",["id"]], implementation:function() {
                    expanded = !expanded
                    layout()
                }}
            }
        })
        controller = $.KeyperDisclosure.alloc.init
        toggle.target = controller
        toggle.action = "toggle:"
        layout()
    } else {
        alert.informativeText = req.prompt
        const pane = $.NSView.alloc.initWithFrame($.NSMakeRect(0,0,360,req.confirm ? 72 : 32))
        const labels = req.confirm ? [t["New vault password"], t["Confirm password"]] : [t["Hidden input"]]
        labels.forEach(function(label, i) {
            const field = $.NSSecureTextField.alloc.initWithFrame($.NSMakeRect(0,(labels.length-i-1)*38,360,28))
            field.placeholderString = label
            pane.addSubview(field)
            inputs.push(field)
        })
        if (req.confirm) inputs[0].nextKeyView = inputs[1]
        alert.accessoryView = pane
        alert.addButtonWithTitle(t.OK)
        alert.addButtonWithTitle(t.Cancel)
        alert.window.initialFirstResponder = inputs[0]
    }
    alert.buttons.objectAtIndex(req.review ? 0 : 1).keyEquivalent = "\u001b"
    app.activateIgnoringOtherApps(true)
    const button = Number(alert.runModal)
    if (req.review) return JSON.stringify({choice:button===1002 ? "approve" : button===1001 ? "reject" : "later"})
    if (button!==1000) return JSON.stringify({choice:"cancel"})
    return JSON.stringify({choice:"input", values:inputs.map(function(field){return ObjC.unwrap(field.stringValue)})})
}
