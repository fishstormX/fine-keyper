$ErrorActionPreference='Stop'
$utf8=[Text.UTF8Encoding]::new($false)
[Console]::InputEncoding=$utf8
[Console]::OutputEncoding=$utf8
$name='fine-keyper-'+$env:KEYPER_PIPE_NAME
$server=$env:KEYPER_PIPE_MODE -eq 'server'
if($server){
  $acl=New-Object IO.Pipes.PipeSecurity
  $acl.SetSecurityDescriptorSddlForm('D:P(A;;GA;;;SY)(A;;GA;;;OW)(A;;0x12019b;;;AU)')
  $p=[IO.Pipes.NamedPipeServerStream]::new($name,'InOut',12,'Byte','Asynchronous',4096,4096,$acl)
  [Console]::WriteLine('"ready"')
  $p.WaitForConnection()
}else{
  $p=[IO.Pipes.NamedPipeClientStream]::new('.',$name,[IO.Pipes.PipeAccessRights]::ReadWrite,[IO.Pipes.PipeOptions]::Asynchronous,[Security.Principal.TokenImpersonationLevel]::Identification,[IO.HandleInheritability]::None)
  $p.Connect(3000)
}
try{
  $read=[IO.StreamReader]::new($p,$utf8)
  $write=[IO.StreamWriter]::new($p,$utf8)
  $write.AutoFlush=$true
  function Read-PipeLine {
    $task=$read.ReadLineAsync()
    if(!$task.Wait(210000) -or $null -eq $task.Result){throw 'pipe closed'}
    return $task.Result
  }
  if($server){
    $line=Read-PipeLine
    $sid=[Security.Principal.NTAccount]::new($p.GetImpersonationUserName()).Translate([Security.Principal.SecurityIdentifier]).Value
    [Console]::WriteLine('"'+$sid+'"')
    [Console]::WriteLine($line)
    $reply=[Console]::ReadLine()
    $write.WriteLine($reply)
    if($reply -eq '{"check":true}'){
      [Console]::WriteLine((Read-PipeLine))
      $write.WriteLine([Console]::ReadLine())
    }
  }else{
    $write.WriteLine([Console]::ReadLine())
    $reply=Read-PipeLine
    [Console]::WriteLine($reply)
    if($reply -eq '{"check":true}'){
      $write.WriteLine([Console]::ReadLine())
      [Console]::WriteLine((Read-PipeLine))
    }
  }
}finally{$p.Dispose()}
