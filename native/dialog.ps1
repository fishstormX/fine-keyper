$ErrorActionPreference = 'Stop'
# Agent and dashboard processes may have pipes but no console code page.
$utf8 = [Text.UTF8Encoding]::new($false)
$reader = [IO.StreamReader]::new([Console]::OpenStandardInput(), $utf8)
$writer = [IO.StreamWriter]::new([Console]::OpenStandardOutput(), $utf8)
$writer.AutoFlush = $true
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$req = $reader.ReadToEnd() | ConvertFrom-Json
$t = $req.labels
$form = New-Object Windows.Forms.Form
$form.Text = 'Fine Keyper'
$form.StartPosition = 'CenterScreen'
$form.FormBorderStyle = 'FixedDialog'
$form.MinimizeBox = $false
$form.MaximizeBox = $false
$form.AutoScaleMode = 'Dpi'
$form.TopMost = $true
function Show-KeyperDialog {
    # Doctor builds the same controls without displaying a window or returning a decision.
    if ($req.probe -eq $true) {
        $form.Dispose()
        $writer.Write('ready')
        exit 0
    }
    if (-not [Environment]::UserInteractive) { exit 2 }
    $form.Add_Shown({ $form.Activate() })
    return $form.ShowDialog()
}
function Button($name,$x,$y,$decision) {
    $b = New-Object Windows.Forms.Button
    $b.SetBounds($x,$y,105,32)
    $b.Text = $name
    $b.DialogResult = $decision
    $form.Controls.Add($b)
    return $b
}
if ($req.review) {
    $title = New-Object Windows.Forms.Label
    $title.SetBounds(16,14,480,28)
    $title.Font = [Drawing.Font]::new($form.Font.FontFamily, 12, [Drawing.FontStyle]::Bold)
    $title.Text = $req.title
    $form.Controls.Add($title)
    $summary = New-Object Windows.Forms.Label
    $summary.UseMnemonic = $false
    $summary.AutoSize = $true
    $summary.MaximumSize = [Drawing.Size]::new(484,0)
    $summary.Location = [Drawing.Point]::new(16,48)
    $summary.Text = $req.summary.Replace("`n","`r`n")
    $form.Controls.Add($summary)
    $y = $summary.Bottom + 14
    $view = New-Object Windows.Forms.TextBox
    $view.Multiline = $true
    $view.SetBounds(16,$y,484,210)
    $view.ReadOnly = $true
    $view.ScrollBars = 'Vertical'
    $view.Text = $req.review.Replace("`n","`r`n")
    $view.Visible = $false
    $form.Controls.Add($view)
    $toggle = Button $t.Details 12 $y 'None'
    $toggle.Width = 144
    $toggle.FlatStyle = 'Flat'
    $toggle.FlatAppearance.BorderSize = 0
    $later = Button $t.Later 156 $y 'Cancel'
    $reject = Button $t.Reject 266 $y 'No'
    $approve = Button $t.Approve 376 $y 'Yes'
    $approve.Width = 125
    $form.CancelButton = $later
    $form.AcceptButton = $later
    $form.ActiveControl = $later
    $form.ClientSize = [Drawing.Size]::new(516,($y+48))
    $toggle.Add_Click({
        $view.Visible = -not $view.Visible
        $toggle.Text = if ($view.Visible) { $t.'Hide details' } else { $t.Details }
        $row = if ($view.Visible) { $view.Bottom + 12 } else { $view.Top }
        foreach ($b in @($toggle,$later,$reject,$approve)) { $b.Top = $row }
        $form.ClientSize = [Drawing.Size]::new($form.ClientSize.Width,($row+48))
        $area = [Windows.Forms.Screen]::FromControl($form).WorkingArea
        $form.Top = [Math]::Max($area.Top, [Math]::Min($form.Top, $area.Bottom - $form.Height))
    })
    $result = Show-KeyperDialog
    $choice = switch ($result) { Yes {'approve'} No {'reject'} default {'later'} }
    $writer.Write((@{choice=$choice} | ConvertTo-Json -Compress))
} else {
    $label = New-Object Windows.Forms.Label
    $label.SetBounds(15,10,435,42)
    $label.UseMnemonic = $false
    $label.Text = $req.prompt
    $form.Controls.Add($label)
    $boxes = @()
    $y = 54
    foreach ($caption in @($t.Value,$t.Confirm)) {
        $l = New-Object Windows.Forms.Label
        $l.SetBounds(15,$y,75,25)
        $l.Text = $caption
        $form.Controls.Add($l)
        $field = New-Object Windows.Forms.TextBox
        $field.UseSystemPasswordChar = $true
        $field.SetBounds(95,$y,350,26)
        $form.Controls.Add($field)
        $boxes += $field
        $y += 36
        if (-not $req.confirm) {break}
    }
    $form.ClientSize = [Drawing.Size]::new(460,($y+55))
    $form.AcceptButton = Button $t.OK 220 $y 'OK'
    $form.CancelButton = Button $t.Cancel 340 $y 'Cancel'
    $form.ActiveControl = $boxes[0]
    if ((Show-KeyperDialog) -eq 'OK') {
        $values = @($boxes | ForEach-Object { $_.Text })
        $writer.Write((@{choice='input';values=$values} | ConvertTo-Json -Compress))
    } else {
        $writer.Write('{"choice":"cancel"}')
    }
}
$form.Dispose()
