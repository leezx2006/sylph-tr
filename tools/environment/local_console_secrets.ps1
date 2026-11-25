. (Join-Path $PSScriptRoot 'local_console_processes.ps1')

function Set-ConsoleAccessAcl {
    param([string]$Path, $AclObject, [switch]$Directory)
    # Set-Acl can request SACL privileges even though only the DACL changed.
    # Persist only the access-control changes with the framework's file API.
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        if ($Directory) { [IO.Directory]::SetAccessControl($Path, $AclObject) }
        else { [IO.File]::SetAccessControl($Path, $AclObject) }
    } else {
        $taskEntry = Get-Item -LiteralPath $Path -Force
        [IO.FileSystemAclExtensions]::SetAccessControl($taskEntry, $AclObject)
    }
}

function Get-ConsoleAccessAcl {
    param([string]$Path, [switch]$Directory)
    $taskSections = [Security.AccessControl.AccessControlSections]::Access
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        if ($Directory) { return [IO.Directory]::GetAccessControl($Path, $taskSections) }
        return [IO.File]::GetAccessControl($Path, $taskSections)
    }
    return [IO.FileSystemAclExtensions]::GetAccessControl((Get-Item -LiteralPath $Path -Force), $taskSections)
}

function Get-LocalConsoleSecret {
    param(
        [Parameter(Mandatory = $true)][string]$Directory,
        [Parameter(Mandatory = $true)]
        [ValidateSet('backend-token.txt', 'browser-session-token.txt')][string]$Name
    )
    $ErrorActionPreference = 'Stop'
    Assert-ConsoleDirectory -Directory $Directory
    if ((Get-Item -LiteralPath $Directory).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Console credential directory must not be a link.'
    }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $existingAcl = Get-ConsoleAccessAcl -Path $Directory -Directory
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
        Set-ConsoleAccessAcl -Path $Directory -AclObject $acl -Directory
    }
    $secretPath = Join-Path $Directory $Name
    Assert-ConsoleRegularFile -Path $secretPath
    if (-not (Test-Path -LiteralPath $secretPath)) {
        # Windows PowerShell 5.1 uses .NET Framework, which has neither the
        # static GetBytes(length) overload nor Convert.ToHexString.
        $randomBytes = New-Object byte[] 32
        $generator = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $generator.GetBytes($randomBytes) }
        finally { $generator.Dispose() }
        $secret = [BitConverter]::ToString($randomBytes).Replace('-', '')
        # CreateNew refuses a concurrent writer instead of overwriting its secret.
        $stream = [IO.File]::Open($secretPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $bytes = [Text.Encoding]::ASCII.GetBytes($secret); $stream.Write($bytes, 0, $bytes.Length) }
        finally { $stream.Dispose() }
    }
    if ((Get-Item -LiteralPath $secretPath).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Console credential must not be a link.'
    }
    # Existing files may have explicit grants even inside a private directory.
    $fileAcl = Get-ConsoleAccessAcl -Path $secretPath
    $fileRules = @($fileAcl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    if (-not ($fileAcl.AreAccessRulesProtected -and $fileRules.Count -eq 1 -and
            $fileRules[0].IdentityReference -eq $identity -and
            $fileRules[0].AccessControlType -eq 'Allow' -and $fileRules[0].FileSystemRights -eq 'FullControl')) {
        $privateFileAcl = [Security.AccessControl.FileSecurity]::new()
        $privateFileAcl.SetAccessRuleProtection($true, $false)
        $privateFileAcl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new($identity, 'FullControl', 'Allow'))
        Set-ConsoleAccessAcl -Path $secretPath -AclObject $privateFileAcl
    }
    if ((Get-Item -LiteralPath $secretPath).Length -gt 128) { throw 'Stored console credential is invalid; not replaced.' }
    $secret = [IO.File]::ReadAllText($secretPath).Trim()
    if ($secret -notmatch '^[A-Fa-f0-9]{64}$') { throw 'Stored console credential is invalid; not replaced.' }
    return $secret
}
