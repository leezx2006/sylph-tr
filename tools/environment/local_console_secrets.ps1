function Get-LocalConsoleSecret {
    param(
        [Parameter(Mandatory = $true)][string]$Directory,
        [Parameter(Mandatory = $true)]
        [ValidateSet('backend-token.txt', 'browser-session-token.txt')][string]$Name
    )
    $ErrorActionPreference = 'Stop'
    New-Item -ItemType Directory -Path $Directory -Force | Out-Null
    if ((Get-Item -LiteralPath $Directory).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Console credential directory must not be a link.'
    }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $existingAcl = Get-Acl -LiteralPath $Directory
    $rules = @($existingAcl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    $privateAcl = $existingAcl.AreAccessRulesProtected -and $rules.Count -eq 1 -and
        $rules[0].IdentityReference -eq $identity -and $rules[0].AccessControlType -eq 'Allow' -and
        $rules[0].FileSystemRights -eq 'FullControl' -and
        $rules[0].InheritanceFlags -eq 'ContainerInherit,ObjectInherit'
    if (-not $privateAcl) {
        # Set the DACL once; a valid existing private ACL is not rewritten.
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetAccessRuleProtection($true, $false)
        $rule = [Security.AccessControl.FileSystemAccessRule]::new($identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.SetAccessRule($rule)
        Set-Acl -LiteralPath $Directory -AclObject $acl
    }
    $secretPath = Join-Path $Directory $Name
    if (-not (Test-Path -LiteralPath $secretPath)) {
        $secret = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
        # CreateNew refuses a concurrent writer instead of overwriting its secret.
        $stream = [IO.File]::Open($secretPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $bytes = [Text.Encoding]::ASCII.GetBytes($secret); $stream.Write($bytes, 0, $bytes.Length) }
        finally { $stream.Dispose() }
    }
    if ((Get-Item -LiteralPath $secretPath).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Console credential must not be a link.'
    }
    $secret = [IO.File]::ReadAllText($secretPath).Trim()
    if ($secret -notmatch '^[A-Fa-f0-9]{64}$') { throw 'Stored console credential is invalid; not replaced.' }
    return $secret
}
