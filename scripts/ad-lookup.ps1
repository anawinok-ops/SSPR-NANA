param(
    [Parameter(Mandatory=$true)][string]$Identifier,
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

    # Escape LDAP special characters in the user-supplied identifier
    $escaped = $Identifier -replace '([\\\*\(\)\x00])', '\$1'

    # Username-only lookup: sAMAccountName exclusively (email/UPN lookup
    # intentionally removed — reset is restricted to username entry now)
    $filter = "(&(objectCategory=person)(objectClass=user)(sAMAccountName=$escaped))"

    $user = Get-ADUser -LDAPFilter $filter -Server $server -Credential $cred -SearchBase $BaseDn `
        -Properties mail, displayName, userPrincipalName, sAMAccountName, Enabled |
        Select-Object -First 1

    if ($null -eq $user -or -not $user.Enabled -or [string]::IsNullOrWhiteSpace($user.mail)) {
        # Do not distinguish "not found" vs "disabled" vs "no email" to the caller's caller
        $result = @{ found = $false }
    }
    else {
        $result = @{
            found          = $true
            samAccountName = $user.SamAccountName
            email          = $user.mail
            displayName    = $user.DisplayName
        }
    }

    $result | ConvertTo-Json -Compress
}
catch {
    # Report error but keep exit code 0 so Node can parse structured output
    $result = @{ found = $false; error = $_.Exception.Message }
    $result | ConvertTo-Json -Compress
}
