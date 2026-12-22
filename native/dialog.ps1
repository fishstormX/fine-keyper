$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
if (-not [Environment]::UserInteractive) { exit 2 }
$req = [Console]::In.ReadToEnd() | ConvertFrom-Json
$form = New-Object Windows.Forms.Form
$form.Text = 'Fine Keyper'
$form.StartPosition = 'CenterScreen'
$form.FormBorderStyle = 'FixedDialog'
$form.MinimizeBox = $false
$form.MaximizeBox = $false
$form.AutoScaleMode = 'Dpi'
$form.TopMost = $true
function Button($name,$x,$y,$decision) {
    $b = New-Object Windows.Forms.Button
    $b.SetBounds($x,$y,105,32)
    $b.Text = $name
    $b.DialogResult = $decision
    $form.Controls.Add($b)
    return $b
}
if ($req.review) {
    $form.ClientSize = [Drawing.Size]::new(680,505)
    $view = New-Object Windows.Forms.TextBox
    $view.SetBounds(15,15,650,430)
    $view.Multiline = $true
    $view.ReadOnly = $true
    $view.ScrollBars = 'Vertical'
    $view.Text = $req.review.Replace("`n","`r`n")
    $form.Controls.Add($view)
    $form.CancelButton = Button 'Later' 320 458 'Cancel'
    $form.AcceptButton = $form.CancelButton
    $null = Button 'Reject' 440 458 'No'
    $null = Button 'Approve' 560 458 'Yes'
    $result = $form.ShowDialog()
    $choice = switch ($result) { Yes {'approve'} No {'reject'} default {'later'} }
    [Console]::Write((@{choice=$choice} | ConvertTo-Json -Compress))
} else {
    $label = New-Object Windows.Forms.Label
    $label.SetBounds(15,10,435,42)
    $label.UseMnemonic = $false
    $label.Text = $req.prompt
    $form.Controls.Add($label)
    $boxes = @()
    $y = 54
    foreach ($caption in @('Value','Confirm')) {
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
    $form.AcceptButton = Button 'OK' 220 $y 'OK'
    $form.CancelButton = Button 'Cancel' 340 $y 'Cancel'
    $form.ActiveControl = $boxes[0]
    if ($form.ShowDialog() -eq 'OK') {
        $values = @($boxes | ForEach-Object { $_.Text })
        [Console]::Write((@{choice='input';values=$values} | ConvertTo-Json -Compress))
    } else {
        [Console]::Write('{"choice":"cancel"}')
    }
}
$form.Dispose()
