param(
  [Parameter(Mandatory=$true)][string]$Config,
  [Parameter(Mandatory=$true)][string]$BackupDirectory,
  [switch]$WhatIf
)
$ErrorActionPreference='Stop'
$project='control-de-seguridad-b4fa7'
$backend=Split-Path -Parent $PSScriptRoot
if($WhatIf){
  [pscustomobject]@{mode='preview';project=$project;operation='encrypted-read-only-backup';schedule='daily';alerts='Application log: ControlSeguridadBackup';active=$false} | ConvertTo-Json -Compress
  exit 0
}
$configPath=(Resolve-Path -LiteralPath $Config).Path
$destination=(Resolve-Path -LiteralPath $BackupDirectory).Path
$srcDir=Split-Path -Parent $configPath
if($srcDir -eq $destination -or $srcDir.StartsWith($destination+'\',[StringComparison]::OrdinalIgnoreCase) -or
   $destination.StartsWith($backend+'\',[StringComparison]::OrdinalIgnoreCase) -or $destination -eq $backend) {
  throw 'Configure la clave fuera de la carpeta de respaldos y del proyecto.'
}
if(!(Get-Acl -LiteralPath $destination).AreAccessRulesProtected -or !(Get-Acl -LiteralPath $srcDir).AreAccessRulesProtected){
  throw 'Las carpetas de configuración y respaldo requieren permisos privados revisados.'
}
$source='ControlSeguridadBackup'
if(![System.Diagnostics.EventLog]::SourceExists($source)){throw 'Registre previamente el origen autorizado de alertas del sistema.'}
if((Test-Path Env:FIREBASE_AUTH_EMULATOR_HOST) -or (Test-Path Env:FIREBASE_DATABASE_EMULATOR_HOST)){throw 'Un trabajo principal no debe usar variables de emulador.'}
$node=(Get-Command node -CommandType Application).Source
$artifact=Join-Path $PSScriptRoot 'backup-rtdb.mjs'
try {
  Push-Location -LiteralPath $backend
  try {
    $result=& $node ("--env-file="+$configPath) $artifact ("--project="+$project) ("--output="+$destination) 2>$null
    if($LASTEXITCODE -ne 0){throw 'Fallo de exportación o verificación.'}
    $receipt=$result | ConvertFrom-Json
    if(!$receipt.ok -or !$receipt.encrypted -or $receipt.project -ne $project){throw 'Recibo de respaldo inválido.'}
    Write-EventLog -LogName Application -Source $source -EventId 7001 -EntryType Information -Message 'Respaldo principal cifrado y verificado.'
    [pscustomobject]@{ok=$true;project=$project;encrypted=$true;capturedAt=$receipt.captureCompletedAt} | ConvertTo-Json -Compress
  } finally {Pop-Location}
} catch {
  Write-EventLog -LogName Application -Source $source -EventId 7002 -EntryType Error -Message 'No se pudo generar o verificar el respaldo principal. Revise la configuración privada.'
  Write-Error 'Respaldo principal fallido; revise el registro local de operaciones.'
  exit 1
}
