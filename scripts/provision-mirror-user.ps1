param(
    [Parameter(Mandatory=$true)][string]$SamAccountName,
    [Parameter(Mandatory=$true)][string]$Password,
    [Parameter(Mandatory=$true)][string]$AdUrl,
    [Parameter(Mandatory=$true)][string]$BaseDn,
    [Parameter(Mandatory=$true)][string]$BindUser,
    [Parameter(Mandatory=$true)][string]$BindPassword,
    [Parameter(Mandatory=$true)][string]$OuName,
    [string]$DisplayName,
    [string]$Email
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

    $targetOu = "$OuName,$BaseDn"

    # Idempotent: if the mirror account already exists (e.g. re-run after a
    # partial failure), don't error out — just report success.
    $existing = Get-ADUser -Filter "SamAccountName -eq '$SamAccountName'" -Server $server -Credential $cred -ErrorAction SilentlyContinue
    if ($existing) {
        $result = @{ success = $true; message = 'Mirror account already exists'; created = $false; distinguishedName = $existing.DistinguishedName }
        $result | ConvertTo-Json -Compress
        exit 0
    }

    $domainSuffix = ($BaseDn -replace ',?DC=', '.' -replace '^\.', '')
    $upn = "$SamAccountName@$domainSuffix"
    $name = if ($DisplayName) { $DisplayName } else { $SamAccountName }
    $newSecurePwd = ConvertTo-SecureString $Password -AsPlainText -Force

    $newUserParams = @{
        Name              = $name
        SamAccountName    = $SamAccountName
        UserPrincipalName = $upn
        AccountPassword   = $newSecurePwd
        Enabled           = $true
        Path              = $targetOu
        Server            = $server
        Credential        = $cred
        ChangePasswordAtLogon = $false
    }
    if ($DisplayName) { $newUserParams['DisplayName'] = $DisplayName }
    if ($Email) { $newUserParams['EmailAddress'] = $Email }

    New-ADUser @newUserParams

    $created = Get-ADUser -Identity $SamAccountName -Server $server -Credential $cred
    $result = @{ success = $true; message = 'Mirror account created'; created = $true; distinguishedName = $created.DistinguishedName }
    $result | ConvertTo-Json -Compress
}
catch {
    $result = @{ success = $false; message = $_.Exception.Message; created = $false }
    $result | ConvertTo-Json -Compress
}
