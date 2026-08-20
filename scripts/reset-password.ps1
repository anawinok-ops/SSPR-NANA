param(
    [Parameter(Mandatory=$true)][string]$SamAccountName,
    [Parameter(Mandatory=$true)][string]$NewPassword,
    [Parameter(Mandatory=$true)][string]$AdUrl,
    [Parameter(Mandatory=$true)][string]$BaseDn,
    [Parameter(Mandatory=$true)][string]$BindUser,
    [Parameter(Mandatory=$true)][string]$BindPassword
)

$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$OutputEncoding = [Console]::OutputEncoding = [System.Text.Encoding]::UTF8

try {
    if (-not (Get-Module -Name ActiveDirectory)) {
        Import-Module ActiveDirectory -ErrorAction Stop -WarningAction SilentlyContinue 3>$null
    }

    $server = ($AdUrl -replace '^ldap://', '')
    $securePwd = ConvertTo-SecureString $BindPassword -AsPlainText -Force
    $cred = New-Object System.Management.Automation.PSCredential($BindUser, $securePwd)

    $newSecurePwd = ConvertTo-SecureString $NewPassword -AsPlainText -Force

    Set-ADAccountPassword -Identity $SamAccountName -NewPassword $newSecurePwd -Reset `
        -Server $server -Credential $cred

    # Unlock the account in case it was locked out (safe no-op if not locked)
    Unlock-ADAccount -Identity $SamAccountName -Server $server -Credential $cred -ErrorAction SilentlyContinue

    $result = @{ success = $true; message = 'Password reset successful' }
    $result | ConvertTo-Json -Compress
}
catch {
    $result = @{ success = $false; message = $_.Exception.Message }
    $result | ConvertTo-Json -Compress
}
