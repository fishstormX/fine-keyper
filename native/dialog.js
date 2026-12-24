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
        alert.messageText = req.title
        alert.informativeText = req.summary
        alert.addButtonWithTitle(t.Later)
        alert.addButtonWithTitle(t.Reject)
        alert.addButtonWithTitle(t.Approve)
        const toggle = $.NSButton.alloc.initWithFrame($.NSMakeRect(0,0,200,26))
        toggle.bordered = false
        toggle.alignment = $.NSTextAlignmentLeft
        const pane = $.NSScrollView.alloc.initWithFrame($.NSMakeRect(0,0,520,270))
        pane.hasVerticalScroller = true
        pane.borderType = $.NSBezelBorder
        const text = $.NSTextView.alloc.initWithFrame($.NSMakeRect(0,0,495,270))
        text.editable = false
        text.verticallyResizable = true
        text.textContainer.widthTracksTextView = true
        text.font = $.NSFont.userFixedPitchFontOfSize(11)
        text.string = req.review
        pane.documentView = text
        let expanded = false
        function layout() {
            const view = $.NSView.alloc.initWithFrame($.NSMakeRect(0,0,expanded ? 520 : 360,expanded ? 300 : 26))
            toggle.title = expanded ? "▾ " + t["Hide details"] : "▸ " + t.Details
            toggle.setFrameOrigin($.NSMakePoint(0, expanded ? 274 : 0))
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
        const pane = $.NSView.alloc.initWithFrame($.NSMakeRect(0,0,360,req.confirm ? 76 : 38))
        const labels = req.confirm ? [t["New vault password"], t["Confirm password"]] : [t["Hidden input"]]
        labels.forEach(function(label, i) {
            const field = $.NSSecureTextField.alloc.initWithFrame($.NSMakeRect(5,5+(labels.length-i-1)*38,350,28))
            field.focusRingType = $.NSFocusRingTypeExterior
            field.placeholderString = t["Click to enter securely"]
            pane.addSubview(field)
            inputs.push(field)
        })
        if (req.confirm) inputs[0].nextKeyView = inputs[1]
        alert.accessoryView = pane
        alert.addButtonWithTitle(t.OK)
        alert.addButtonWithTitle(t.Cancel)
        alert.layout
        const window = alert.window
        window.initialFirstResponder = inputs[0]

        // An accessory app can be visible before macOS grants keyboard
        // focus. Retry once in the modal loop, never on later app switches.
        function updateFocus() {
            const active = app.active && window.keyWindow
            inputs.forEach(function(field, i) {
                field.placeholderString = active ? labels[i] : t["Click to enter securely"]
            })
            if (!active) return
            // Keep the confirmation field selected if the user tabbed to it.
            if (inputs.every(function(field) { return field.currentEditor.isNil() })) {
                window.makeFirstResponder(inputs[0])
            }
            inputs.forEach(function(field) {
                const editor = field.currentEditor
                if (!editor.isNil()) editor.insertionPointColor = $.NSColor.labelColor
            })
        }
        ObjC.registerSubclass({
            name: "KeyperInputFocus",
            methods: {
                "show:": {types:["void",["id"]], implementation:function() {
                    if (!app.active) app.activateIgnoringOtherApps(true)
                    if (!window.keyWindow) window.makeKeyWindow
                    updateFocus()
                }},
                "focus:": {types:["void",["id"]], implementation:updateFocus}
            }
        })
        controller = $.KeyperInputFocus.alloc.init
        const center = $.NSNotificationCenter.defaultCenter
        center.addObserverSelectorNameObject(controller,"focus:",$.NSWindowDidBecomeKeyNotification,window)
        center.addObserverSelectorNameObject(controller,"focus:",$.NSWindowDidResignKeyNotification,window)
        center.addObserverSelectorNameObject(controller,"focus:",$.NSApplicationDidBecomeActiveNotification,app)
        center.addObserverSelectorNameObject(controller,"focus:",$.NSApplicationDidResignActiveNotification,app)
        const focusTimer = $.NSTimer.timerWithTimeIntervalTargetSelectorUserInfoRepeats(0.05,controller,"show:",null,false)
        $.NSRunLoop.currentRunLoop.addTimerForMode(focusTimer,$.NSModalPanelRunLoopMode)
    }
    alert.buttons.objectAtIndex(req.review ? 0 : 1).keyEquivalent = "\u001b"
    app.activateIgnoringOtherApps(true)
    const button = Number(alert.runModal)
    if (req.review) return JSON.stringify({choice:button===1002 ? "approve" : button===1001 ? "reject" : "later"})
    $.NSNotificationCenter.defaultCenter.removeObserver(controller)
    if (button!==1000) return JSON.stringify({choice:"cancel"})
    return JSON.stringify({choice:"input", values:inputs.map(function(field){return ObjC.unwrap(field.stringValue)})})
}
