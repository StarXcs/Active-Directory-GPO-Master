<#
.SYNOPSIS
    GPO Master - view and manage GPO links and link order (precedence), with logging and rollback.

.DESCRIPTION
    Prompts for a mode at start:
      [1] VIEW     - read-only: OU links + link order, effective (inherited) precedence,
                     where a GPO is linked, all GPOs with link counts, full CSV link report,
                     a GPO map snapshot (every GPO, its settings and links) for Excel,
                     and an FSMO role check (who holds each role and whether it responds).
      [2] CHANGE   - create a GPO and link it to one or more OUs, link an existing GPO,
                     change link order (precedence), enable/enforce a link, remove a link.
      [R] ROLLBACK - put OU links back the way they were before a previous change.

.NOTES
    - Open PowerShell ISE AS your Domain Admin account (Shift + right-click > Run as different user).
      The GroupPolicy cmdlets have no -Credential parameter, so the ISE session must be the DA.
    - Requires RSAT: Group Policy Management Tools + AD DS Tools.
    - Every change shows a plan and needs YES to apply, then is verified on the DC.
    - Logging : %TEMP%\GPOMaster\Logs - text log, JSON lines (SIEM-friendly), change-log CSV, transcript.
    - Rollback: every change saves a rollback point (before + after state) to %TEMP%\GPOMaster\Rollback.
                Press [R] then Enter to undo the most recent change. A rollback also saves a rollback point.
    - Speed   : links are read straight from AD (gPLink) in bulk. This is checked against
                Get-GPInheritance at start-up and falls back to it automatically if they don't match.
    - Link Order 1 = highest precedence (wins when settings conflict).
#>

#region ============================ VARIABLES ============================

# --- Environment ---
$Domain          = 'lab.local'      # FQDN of the domain to manage. Blank = your logged-on domain (or pick from a list)
$Server          = ''                     # Domain controller to use. Blank = PDC Emulator (same default as GPMC)
$DryRun          = $false                 # $true = show what would change, change nothing
$UseGridView     = $true                  # $true = pick OUs/GPOs from a pop-up list. $false = type them

# --- Change control ---
$RequireChangeTicket = $false             # $false = ticket number is asked but optional (press Enter to skip). $true = required
                                          # Any ticket entered is saved in all logs and the rollback point
                                          # Changes to the domain root, Domain Controllers OU or the default GPOs always need extra confirmation

# --- Performance ---
$FastLinkParsing = $true                  # $true = read links straight from AD in bulk (much faster with many GPOs/OUs)
$CacheMinutes    = 10                     # Keep the GPO and OU lists in memory this long. 0 = always re-read. [F] refreshes

# --- GPO map snapshot (View > [6]) ---
$MapFolder          = ''                  # Where snapshots are saved. Blank = %TEMP%\GPOMaster\Reports (use a share/Documents to keep long-term)
$MapIncludeSettings = $true               # $true = include every setting (reads each GPO's report - takes minutes with many GPOs)
                                          # $false = GPOs + links only (takes seconds)
$MapSaveRawXml      = $true               # $true = also save each GPO's full XML report (complete detail for audits / later comparison)
$MapExcel           = $true               # $true = also build one .xlsx workbook if the ImportExcel module is installed

# --- Logging & rollback ---
$LogFolder             = Join-Path $env:TEMP 'GPOMaster'   # Logs, reports, snapshots and rollback points
$LogLevel              = 'INFO'           # DEBUG | INFO | WARN | ERROR  (DEBUG also logs the exact commands run)
$LogJson               = $true            # $true = also write JSON lines (.jsonl) for SIEM ingestion
$LogRetentionDays      = 30               # Delete logs/reports/snapshots older than this. 0 = keep forever
$RollbackRetentionDays = 90               # Delete rollback points older than this. 0 = keep forever

# --- Defaults for create / link (press Enter at a prompt to accept) ---
$NewGpoName      = ''                     # e.g. 'WKS - Disable USB Storage'
$NewGpoComment   = ''                     # Description saved on the GPO
$NewGpoStatus    = 'AllSettingsEnabled'   # AllSettingsEnabled | UserSettingsDisabled | ComputerSettingsDisabled | AllSettingsDisabled
$ExistingGpoName = ''                     # Default GPO for "link existing", "where linked", "remove link"
$TargetOUs       = @(                     # One or more OU DNs to link to
    # 'OU=Workstations,DC=corp,DC=contoso,DC=com'
    # 'OU=Laptops,DC=corp,DC=contoso,DC=com'
)
$LinkEnabled     = 'Yes'                  # Yes | No
$LinkEnforced    = 'No'                   # Yes | No
$LinkOrder       = $null                  # $null = bottom (lowest precedence). 1 = top (highest precedence)

# --- Default OU for viewing / reordering / link options ---
$ManageOU        = ''                     # e.g. 'OU=Workstations,DC=corp,DC=contoso,DC=com'

#endregion

#region ============================ LOGGING ============================

function Add-LogLine {
    # Appends one line as UTF-8 without BOM (clean for SIEM ingestion).
    param([string]$Path, [string]$Line)
    try { [System.IO.File]::AppendAllText($Path, $Line + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false))) } catch { }
}

function Write-Log {
    param(
        [ValidateSet('DEBUG', 'INFO', 'WARN', 'ERROR', 'CHANGE')]
        [string]$Level = 'INFO',
        [string]$Message,
        [hashtable]$Data
    )
    $rank = @{ DEBUG = 0; INFO = 1; WARN = 2; ERROR = 3; CHANGE = 4 }
    if ($rank[$Level] -lt $rank[$LogLevel]) { return }

    $changeId = if ($script:CurrentChangeId) { $script:CurrentChangeId } else { '-' }
    $dataText = ''
    if ($Data) {
        $dataText = ' | ' + (($Data.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join '; ')
    }
    $line = '{0} [{1,-6}] [{2}] [{3}] [{4}] {5}{6}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss.fff'),
            $Level, $SessionId, $RunAsUser, $changeId, $Message, $dataText
    Add-LogLine -Path $LogFile -Line $line

    if ($LogJson) {
        $rec = [ordered]@{
            time     = (Get-Date).ToString('o')
            level    = $Level
            session  = $SessionId
            user     = $RunAsUser
            computer = $env:COMPUTERNAME
            domain   = $Domain
            server   = $Server
            changeId = $script:CurrentChangeId
            ticket   = $script:ChangeTicket
            dryRun   = $DryRun
            message  = $Message
        }
        if ($Data) { foreach ($k in $Data.Keys) { $rec["data_$k"] = "$($Data[$k])" } }
        Add-LogLine -Path $JsonLogFile -Line (ConvertTo-Json -InputObject $rec -Compress)
    }
}

function Write-LogError {
    param([string]$Context, $ErrorRecord)
    Write-Log -Level ERROR -Message "$Context : $($ErrorRecord.Exception.Message)" -Data @{
        ExceptionType = $ErrorRecord.Exception.GetType().FullName
        Line          = $ErrorRecord.InvocationInfo.ScriptLineNumber
        Command       = "$($ErrorRecord.InvocationInfo.MyCommand)"
        Category      = "$($ErrorRecord.CategoryInfo.Category)"
        Stack         = ("$($ErrorRecord.ScriptStackTrace)" -replace "`r?`n", ' <- ')
    }
}

function Remove-OldLogFiles {
    try {
        if ($LogRetentionDays -gt 0) {
            $cut = (Get-Date).AddDays(-$LogRetentionDays)
            $old = @(Get-ChildItem -Path $LogsFolder, $SnapshotFolder, $ReportFolder -File -ErrorAction SilentlyContinue |
                     Where-Object { $_.LastWriteTime -lt $cut })
            $old | Remove-Item -Force -ErrorAction SilentlyContinue
            if ($old.Count -gt 0) { Write-Log -Level INFO -Message "Retention: removed $($old.Count) log/report/snapshot file(s) older than $LogRetentionDays days" }
        }
        if ($RollbackRetentionDays -gt 0) {
            $cut = (Get-Date).AddDays(-$RollbackRetentionDays)
            $old = @(Get-ChildItem -Path $RollbackFolder -Filter '*.xml' -File -ErrorAction SilentlyContinue |
                     Where-Object { $_.LastWriteTime -lt $cut })
            $old | Remove-Item -Force -ErrorAction SilentlyContinue
            if ($old.Count -gt 0) { Write-Log -Level INFO -Message "Retention: removed $($old.Count) rollback point(s) older than $RollbackRetentionDays days" }
        }
    }
    catch { Write-LogError -Context 'Retention cleanup' -ErrorRecord $_ }
}

#endregion

#region ============================ HELPERS ============================

function Write-Header {
    param([string]$Text)
    Write-Host ''
    Write-Host ('=' * 72) -ForegroundColor DarkCyan
    Write-Host "  $Text" -ForegroundColor Cyan
    Write-Host ('=' * 72) -ForegroundColor DarkCyan
}

function Read-WithDefault {
    param([string]$Prompt, $Default)
    $shown = if ("$Default" -ne '') { " [$Default]" } else { '' }
    $value = Read-Host "$Prompt$shown"
    if ([string]::IsNullOrWhiteSpace($value)) { return $Default }
    return $value.Trim()
}

function Read-YesNo {
    param([string]$Prompt, [bool]$Default = $false)
    $hint = if ($Default) { 'Y/n' } else { 'y/N' }
    while ($true) {
        $a = Read-Host "$Prompt ($hint)"
        $a = "$a".Trim()
        if ($a -eq '')             { return $Default }
        if ($a -match '^(y|yes)$') { return $true }
        if ($a -match '^(n|no)$')  { return $false }
        Write-Host '  Please answer Y or N.' -ForegroundColor Yellow
    }
}

function Read-Number {
    param([string]$Prompt, [int]$Min, [int]$Max)
    while ($true) {
        $a = Read-Host "$Prompt [$Min-$Max, Enter = cancel]"
        $a = "$a".Trim()
        if ($a -eq '') { return $null }
        $n = 0
        if ([int]::TryParse($a, [ref]$n) -and $n -ge $Min -and $n -le $Max) { return $n }
        Write-Host "  Enter a number from $Min to $Max." -ForegroundColor Yellow
    }
}

function Confirm-Plan {
    $script:ChangeTicket = ''
    if ($DryRun) {
        Write-Host "`n  DRY RUN is ON - nothing will be changed." -ForegroundColor Yellow
        Write-Log -Level INFO -Message 'Plan shown (dry run)'
        return $true
    }
    $tkPrompt = if ($RequireChangeTicket) { 'Change / ticket number (required)' } else { 'Change / ticket number (optional - press Enter to skip)' }
    $tk = "$(Read-Host $tkPrompt)".Trim()
    if (-not $tk -and $RequireChangeTicket) {
        Write-Host '  A change/ticket number is required. Cancelled - no changes made.' -ForegroundColor Yellow
        Write-Log -Level INFO -Message 'Plan cancelled - no change ticket given'
        return $false
    }
    $script:ChangeTicket = $tk
    $a = Read-Host 'Type YES to apply these changes (anything else cancels)'
    if ("$a".Trim() -eq 'YES') {
        Write-Log -Level INFO -Message 'Plan confirmed by user'
        return $true
    }
    Write-Host '  Cancelled. No changes made.' -ForegroundColor Yellow
    Write-Log -Level INFO -Message 'Plan cancelled by user'
    $script:ChangeTicket = ''
    return $false
}

function Confirm-HighImpact {
    # Extra confirmation for changes that hit the domain root, the Domain Controllers OU,
    # or the two default GPOs. Requires typing the domain name.
    param([string[]]$Targets, [string[]]$GpoIds)
    $reasons = @()
    foreach ($t in @($Targets | Where-Object { $_ })) {
        if ($t -eq $DomainDN)      { $reasons += "Domain root ($Domain) - affects EVERY user and computer in the domain" }
        if ($t -eq $script:DcOuDN) { $reasons += 'Domain Controllers OU - affects EVERY domain controller' }
    }
    foreach ($id in @($GpoIds | Where-Object { $_ })) {
        if ($script:ProtectedGpoIds.ContainsKey("$id".ToLower())) { $reasons += "Default GPO: $($script:ProtectedGpoIds["$id".ToLower()])" }
    }
    $reasons = @($reasons | Select-Object -Unique)
    if ($reasons.Count -eq 0) { return $true }

    Write-Host "`n  HIGH-IMPACT CHANGE" -ForegroundColor Red
    $reasons | ForEach-Object { Write-Host "    - $_" -ForegroundColor Red }
    Write-Log -Level WARN -Message 'High-impact change requested' -Data @{ Reasons = ($reasons -join '; ') }
    if ($DryRun) { return $true }
    $typed = "$(Read-Host "Type the domain name ($Domain) to continue")".Trim()
    if ($typed -eq $Domain) {
        Write-Log -Level INFO -Message 'High-impact change acknowledged'
        return $true
    }
    Write-Host '  Domain name did not match. Cancelled - no changes made.' -ForegroundColor Yellow
    Write-Log -Level INFO -Message 'High-impact change cancelled'
    return $false
}

function Write-ChangeLog {
    param([string]$Action, [string]$Gpo, [string]$Target, [string]$Detail, [string]$Result)
    try {
        [pscustomobject]@{
            Timestamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
            ChangeId  = $script:CurrentChangeId
            Ticket    = $script:ChangeTicket
            Session   = $SessionId
            User      = $RunAsUser
            Domain    = $Domain
            Server    = $Server
            Action    = $Action
            GPO       = $Gpo
            Target    = $Target
            Detail    = $Detail
            Result    = $Result
        } | Export-Csv -Path $ChangeLogPath -Append -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
    }
    catch {
        Write-Host "  Could not write change log (file open in Excel?): $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

function Invoke-Change {
    # Runs one change, honors $DryRun, prints result, writes the logs and counts success/failure.
    param(
        [string]$Description,
        [scriptblock]$Action,
        [string]$LogAction,
        [string]$LogGpo,
        [string]$LogTarget,
        [string]$LogDetail
    )
    $logData = @{ Action = $LogAction; GPO = $LogGpo; Target = $LogTarget; Detail = $LogDetail; Ticket = $script:ChangeTicket }
    if ($DryRun) {
        Write-Host "  [DRY RUN] $Description" -ForegroundColor Yellow
        Write-Log -Level INFO -Message "[DRY RUN] $Description" -Data $logData
        Write-ChangeLog -Action $LogAction -Gpo $LogGpo -Target $LogTarget -Detail $LogDetail -Result 'DryRun'
        return $true
    }
    try {
        $ErrorActionPreference = 'Stop'
        if ($LogLevel -eq 'DEBUG') {
            Write-Log -Level DEBUG -Message "Executing: $Description" -Data @{ Code = ($Action.ToString().Trim() -replace '\s+', ' ') }
        }
        & $Action | Out-Null
        $script:ChangeSuccesses++
        Write-Host "  [OK] $Description" -ForegroundColor Green
        Write-Log -Level CHANGE -Message $Description -Data ($logData + @{ Result = 'Success' })
        Write-ChangeLog -Action $LogAction -Gpo $LogGpo -Target $LogTarget -Detail $LogDetail -Result 'Success'
        return $true
    }
    catch {
        $script:ChangeFailures++
        Write-Host "  [FAILED] $Description" -ForegroundColor Red
        Write-Host "           $($_.Exception.Message)" -ForegroundColor Red
        Write-LogError -Context "FAILED: $Description" -ErrorRecord $_
        Write-ChangeLog -Action $LogAction -Gpo $LogGpo -Target $LogTarget -Detail $LogDetail -Result "Failed: $($_.Exception.Message)"
        return $false
    }
}

function Save-LinkSnapshot {
    # Saves an OU's link order to CSV (readable copy of the rollback point's before-state).
    # Pass -Links to avoid re-reading AD.
    param([string]$Target, $Links)
    if ($DryRun) { return }
    try {
        if ($null -eq $Links) { $Links = @(Get-LinkState -Target $Target) }
        $Links = @($Links | Where-Object { $_ } | Sort-Object Order)
        if ($Links.Count -eq 0) { return }
        $safe = (($Target -split ',')[0] -replace '^(OU|DC)=', '') -replace '[^\w\-]', '_'
        $file = Join-Path $SnapshotFolder ("Snapshot_{0}_{1}.csv" -f $safe, (Get-Date -Format 'yyyyMMdd_HHmmss_fff'))
        $Links | Select-Object Order, DisplayName, GpoId, Enabled, Enforced, @{ n = 'Target'; e = { $Target } } |
            Export-Csv -Path $file -NoTypeInformation -Encoding UTF8
        Write-Host "  Snapshot saved: $file" -ForegroundColor DarkGray
        Write-Log -Level DEBUG -Message 'Snapshot saved' -Data @{ Target = $Target; File = $file }
    }
    catch {
        Write-Host "  Could not save snapshot for $Target : $($_.Exception.Message)" -ForegroundColor Yellow
        Write-LogError -Context "Snapshot $Target" -ErrorRecord $_
    }
}

function Test-DomainAdmin {
    # $true / $false, or $null if it could not be checked (e.g. account from another domain)
    try {
        $sid   = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $user  = Get-ADUser -Identity $sid -Properties tokenGroups @ad -ErrorAction Stop
        $daSid = "$($DomainObj.DomainSID.Value)-512"
        return (@($user.tokenGroups | ForEach-Object { $_.Value }) -contains $daSid)
    }
    catch { return $null }
}

#endregion

#region ============================ DATA / CACHE ============================

function Test-CacheValid {
    param($Time)
    return ($CacheMinutes -gt 0 -and $Time -and ((Get-Date) - $Time).TotalMinutes -lt $CacheMinutes)
}

function Clear-DataCache {
    $script:GpoInventory = $null
    $script:OuCache      = $null
}

function ConvertTo-LdapFilterValue {
    # Escapes a value for use inside an LDAP filter (RFC 4515). Backslash must be first.
    param([string]$Value)
    $Value -replace '\\', '\5c' -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29' -replace "`0", '\00'
}

function Get-GpoInventory {
    # All GPOs in the domain from ONE LDAP query (much faster than Get-GPO -All). Keyed by lowercase GUID.
    param([switch]$Refresh)
    if (-not $Refresh -and $script:GpoInventory -and (Test-CacheValid $script:GpoInventoryTime)) { return $script:GpoInventory }
    $sw   = [Diagnostics.Stopwatch]::StartNew()
    $objs = Get-ADObject -SearchBase "CN=Policies,CN=System,$DomainDN" -SearchScope OneLevel `
        -LDAPFilter '(objectClass=groupPolicyContainer)' -Properties displayName, flags, whenCreated, whenChanged @ad -ErrorAction Stop
    $map = @{}
    foreach ($o in $objs) {
        $id = ($o.Name -replace '[{}]', '').ToLower()
        $status = switch ([int]$o.flags) {
            0       { 'AllSettingsEnabled' }
            1       { 'UserSettingsDisabled' }
            2       { 'ComputerSettingsDisabled' }
            3       { 'AllSettingsDisabled' }
            default { "Flags=$($o.flags)" }
        }
        $map[$id] = [pscustomobject]@{
            DisplayName      = $o.displayName
            GpoStatus        = $status
            CreationTime     = $o.whenCreated
            ModificationTime = $o.whenChanged
            Id               = $id
        }
    }
    $script:GpoInventory     = $map
    $script:GpoInventoryTime = Get-Date
    Write-Log -Level DEBUG -Message 'GPO inventory loaded' -Data @{ Count = $map.Count; Ms = $sw.ElapsedMilliseconds }
    return $map
}

function Get-OUList {
    # Domain root + all OUs, cached for $CacheMinutes.
    if ($script:OuCache -and (Test-CacheValid $script:OuCacheTime)) { return $script:OuCache }
    $list  = @([pscustomobject]@{ Name = '(Domain root)'; CanonicalName = "$Domain/"; DistinguishedName = $DomainDN })
    $list += Get-ADOrganizationalUnit -Filter * -SearchBase $DomainDN -Properties CanonicalName @ad -ErrorAction Stop |
             Sort-Object CanonicalName | Select-Object Name, CanonicalName, DistinguishedName
    $script:OuCache     = $list
    $script:OuCacheTime = Get-Date
    Write-Log -Level DEBUG -Message 'OU list loaded' -Data @{ Count = $list.Count }
    return $list
}

function Get-LinkedContainers {
    Get-ADObject -LDAPFilter '(&(|(objectClass=organizationalUnit)(objectClass=domainDNS))(gPLink=*))' `
        -SearchBase $DomainDN -SearchScope Subtree -Properties gPLink, gPOptions, CanonicalName @ad -ErrorAction Stop
}

function ConvertFrom-GpLink {
    # Parses gPLink: [LDAP://cn={GUID},cn=policies,cn=system,DC=...;flags]...
    # flags: 1 = link disabled, 2 = enforced. Order direction is verified at start-up (Test-FastLinkParsing).
    param([string]$GpLink, $Inventory)
    if ([string]::IsNullOrWhiteSpace($GpLink)) { return }
    $inv     = if ($Inventory) { $Inventory } else { Get-GpoInventory }
    $entries = @([regex]::Matches($GpLink, '\[LDAP://([^;\]]+);(\d+)\]', 'IgnoreCase'))
    $n = $entries.Count
    for ($k = 0; $k -lt $n; $k++) {
        $path  = $entries[$k].Groups[1].Value
        $flags = [int]$entries[$k].Groups[2].Value
        $idM   = [regex]::Match($path, '\{([0-9a-fA-F-]{36})\}')
        if (-not $idM.Success) { continue }
        $id    = $idM.Groups[1].Value.ToLower()
        $dcIdx = $path.IndexOf(',DC=', [StringComparison]::OrdinalIgnoreCase)
        $gpoDomainDN = if ($dcIdx -ge 0) { $path.Substring($dcIdx + 1) } else { $DomainDN }
        if ($gpoDomainDN -ne $DomainDN) {
            $status = 'OtherDomain'
            $name   = "(other domain: $((($gpoDomainDN -replace ',?DC=', '.')).Trim('.'))) {$id}"
        }
        elseif ($inv.ContainsKey($id)) {
            $status = 'OK'
            $name   = $inv[$id].DisplayName
        }
        else {
            $status = 'Orphaned'
            $name   = "(deleted GPO) {$id}"
        }
        [pscustomobject]@{
            Order       = $(if ($script:GpLinkReversed) { $n - $k } else { $k + 1 })
            GpoId       = $id
            DisplayName = $name
            Enabled     = -not ($flags -band 1)
            Enforced    = [bool]($flags -band 2)
            Status      = $status
        }
    }
}

function Get-ContainerLinkInfo {
    # Links + block-inheritance for one OU/domain root. Fast path = one AD read; fallback = Get-GPInheritance.
    param([string]$Target, $AdObject, $Inventory)
    if ($script:FastLinks) {
        $o = if ($AdObject) { $AdObject } else { Get-ADObject -Identity $Target -Properties gPLink, gPOptions @ad -ErrorAction Stop }
        return [pscustomobject]@{
            Target             = $o.DistinguishedName
            InheritanceBlocked = ((([int]$o.gPOptions) -band 1) -eq 1)
            Links              = @(ConvertFrom-GpLink -GpLink $o.gPLink -Inventory $Inventory | Sort-Object Order)
        }
    }
    $inh = Get-GPInheritance -Target $Target @gp -ErrorAction Stop
    [pscustomobject]@{
        Target             = $Target
        InheritanceBlocked = [bool]$inh.GpoInheritanceBlocked
        Links              = @($inh.GpoLinks | Sort-Object Order | ForEach-Object {
            [pscustomobject]@{
                Order       = $_.Order
                GpoId       = $_.GpoId.ToString()
                DisplayName = $_.DisplayName
                Enabled     = [bool]$_.Enabled
                Enforced    = [bool]$_.Enforced
                Status      = 'OK'
            }
        })
    }
}

function Get-ContainerLinkInfoBatch {
    # Reads many OUs at once (50 per LDAP query). Returns hashtable: DN -> link info.
    param([string[]]$Targets)
    $result  = @{}
    $targets = @($Targets | Where-Object { $_ } | Select-Object -Unique)
    if (-not $script:FastLinks) {
        foreach ($t in $targets) { $result[$t] = Get-ContainerLinkInfo -Target $t }
        return $result
    }
    $inv = Get-GpoInventory
    for ($i = 0; $i -lt $targets.Count; $i += 50) {
        $chunk  = $targets[$i..([math]::Min($i + 49, $targets.Count - 1))]
        $filter = '(|' + (($chunk | ForEach-Object { "(distinguishedName=$(ConvertTo-LdapFilterValue $_))" }) -join '') + ')'
        foreach ($o in (Get-ADObject -LDAPFilter $filter -SearchBase $DomainDN -SearchScope Subtree -Properties gPLink, gPOptions @ad -ErrorAction Stop)) {
            $result[$o.DistinguishedName] = Get-ContainerLinkInfo -Target $o.DistinguishedName -AdObject $o -Inventory $inv
        }
    }
    foreach ($t in $targets) { if (-not $result.ContainsKey($t)) { throw "OU not found: $t" } }
    return $result
}

function Get-LinkState {
    # Plain, serializable list of an OU's links (used for plans, rollback points and snapshots).
    param([string]$Target)
    (Get-ContainerLinkInfo -Target $Target).Links
}

function Test-FastLinkParsing {
    # Compares the fast gPLink parser with Get-GPInheritance on up to 3 OUs that have 2+ links.
    # Uses the fast path only if they match exactly; otherwise falls back to Get-GPInheritance.
    $script:FastLinks = $false
    if (-not $FastLinkParsing) { Write-Log -Level INFO -Message 'Fast link parsing turned off by variable'; return }
    try {
        $sample = @(Get-LinkedContainers |
                    Where-Object { ([regex]::Matches([string]$_.gPLink, '\[LDAP://', 'IgnoreCase')).Count -ge 2 } |
                    Select-Object -First 3)
        if ($sample.Count -eq 0) { Write-Log -Level WARN -Message 'No OU with 2+ links to verify fast parsing - using Get-GPInheritance'; return }

        $real = @{}
        foreach ($c in $sample) { $real[$c.DistinguishedName] = Get-LinkSignature (Get-ContainerLinkInfo -Target $c.DistinguishedName).Links }

        foreach ($reversed in $true, $false) {
            $script:GpLinkReversed = $reversed
            $match = $true
            foreach ($c in $sample) {
                if ((Get-LinkSignature (ConvertFrom-GpLink -GpLink $c.gPLink)) -ne $real[$c.DistinguishedName]) { $match = $false; break }
            }
            if ($match) {
                $script:FastLinks = $true
                Write-Log -Level INFO -Message 'Fast link parsing verified against Get-GPInheritance' -Data @{ Reversed = $reversed; Samples = $sample.Count }
                return
            }
        }
        Write-Log -Level WARN -Message 'Fast link parsing did not match Get-GPInheritance - using Get-GPInheritance'
    }
    catch {
        $script:FastLinks = $false
        Write-LogError -Context 'Fast link parsing check' -ErrorRecord $_
    }
}

#endregion

#region ============================ SELECTION ============================

function Select-OU {
    param(
        [string]$Purpose = 'use',
        [string[]]$Default,
        [switch]$Multiple
    )
    $picked   = @()
    $fromGrid = $false
    $Default  = @($Default | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if (-not $Multiple -and $Default.Count -gt 1) { $Default = @($Default[0]) }

    if ($Default.Count -gt 0) {
        Write-Host "`n  Default OU(s) from variables:" -ForegroundColor DarkGray
        $Default | ForEach-Object { Write-Host "    $_" }
        if (Read-YesNo 'Use the default?' -Default $true) { $picked = $Default }
    }

    if ($picked.Count -eq 0) {
        if ($UseGridView) {
            $mode   = if ($Multiple) { 'Multiple' } else { 'Single' }
            $title  = if ($Multiple) { "Select OU(s) to $Purpose  (Ctrl+Click for multiple, then OK)" } else { "Select the OU to $Purpose" }
            $picked = @(Get-OUList | Out-GridView -Title $title -OutputMode $mode | ForEach-Object { $_.DistinguishedName })
            $fromGrid = $true
        }
        else {
            $hint   = if ($Multiple) { ' (separate multiple with ;)' } else { '' }
            $raw    = Read-Host "Enter OU distinguished name$hint"
            $picked = @("$raw" -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        }
    }

    $valid = @()
    if ($fromGrid) {
        $valid = $picked    # came straight from AD - no need to re-check each one
    }
    else {
        foreach ($dn in $picked) {
            try {
                $obj = Get-ADObject -Identity $dn @ad -ErrorAction Stop
                if ($obj.ObjectClass -notin 'organizationalUnit', 'domainDNS') {
                    Write-Host "  Skipped (not an OU or domain root): $dn" -ForegroundColor Yellow
                    Write-Log -Level WARN -Message 'OU selection skipped (not an OU/domain)' -Data @{ DN = $dn }
                    continue
                }
                $valid += $obj.DistinguishedName
            }
            catch {
                Write-Host "  Not found: $dn" -ForegroundColor Red
                Write-Log -Level WARN -Message 'OU selection not found' -Data @{ DN = $dn }
            }
        }
    }
    if ($valid.Count -eq 0) { Write-Host '  No OU selected.' -ForegroundColor Yellow }
    Write-Log -Level DEBUG -Message 'OU selection' -Data @{ Purpose = $Purpose; Selected = ($valid -join '; ') }
    if ($Multiple) { return $valid } else { return ($valid | Select-Object -First 1) }
}

function Get-GpoById {
    param([string]$Id)
    try { Get-GPO -Guid ([guid]$Id) @gp -ErrorAction Stop } catch { $null }
}

function Get-GpoByName {
    # Looks the name up in the inventory first, so duplicate names are caught instead of erroring.
    param([string]$Name, [switch]$Refresh)
    $hits = @((Get-GpoInventory -Refresh:$Refresh).Values | Where-Object { $_.DisplayName -eq $Name })
    if ($hits.Count -eq 0) { return $null }
    if ($hits.Count -gt 1) {
        Write-Host "  $($hits.Count) GPOs share the name '$Name'. Pick the right one from the list (by GUID)." -ForegroundColor Yellow
        Write-Log -Level WARN -Message 'Duplicate GPO name' -Data @{ Name = $Name; Ids = (($hits | ForEach-Object { $_.Id }) -join '; ') }
        return $null
    }
    return (Get-GpoById -Id $hits[0].Id)
}

function Select-Gpo {
    param([string]$Default)
    if ($Default) {
        $g = Get-GpoByName -Name $Default
        if ($g) {
            Write-Host "`n  Default GPO from variables: $($g.DisplayName)" -ForegroundColor DarkGray
            if (Read-YesNo 'Use this GPO?' -Default $true) { return $g }
        }
        else {
            Write-Host "  Default GPO '$Default' not found (or name is not unique)." -ForegroundColor Yellow
        }
    }
    if ($UseGridView) {
        $sel = (Get-GpoInventory).Values | Sort-Object DisplayName |
               Select-Object DisplayName, GpoStatus, ModificationTime, Id |
               Out-GridView -Title 'Select a GPO' -OutputMode Single
        if (-not $sel) { Write-Host '  No GPO selected.' -ForegroundColor Yellow; return $null }
        $g = Get-GpoById -Id $sel.Id
        if (-not $g) {
            Write-Host '  That GPO no longer exists. The list has been refreshed - try again.' -ForegroundColor Yellow
            Clear-DataCache
        }
        return $g
    }
    $name = Read-Host 'Enter GPO name'
    $g = Get-GpoByName -Name "$name".Trim()
    if (-not $g) { Write-Host "  GPO '$name' not found." -ForegroundColor Red }
    return $g
}

function Read-LinkOptions {
    $enabled  = Read-YesNo 'Link enabled?' -Default ($LinkEnabled -eq 'Yes')
    $enforced = Read-YesNo 'Enforced?'     -Default ($LinkEnforced -eq 'Yes')
    $defText  = if ($LinkOrder) { "$LinkOrder" } else { 'bottom' }
    $raw      = Read-Host "Link order (1 = top/highest precedence, B = bottom) [Enter = $defText]"
    $raw      = "$raw".Trim()
    $order    = $null
    if ($raw -eq '')                      { $order = $LinkOrder }
    elseif ($raw -match '^(b|bottom)$')   { $order = $null }
    elseif ($raw -match '^\d+$' -and [int]$raw -ge 1) { $order = [int]$raw }
    else { Write-Host '  Not a valid number - using bottom.' -ForegroundColor Yellow }

    [pscustomobject]@{
        Enabled  = $(if ($enabled)  { 'Yes' } else { 'No' })
        Enforced = $(if ($enforced) { 'Yes' } else { 'No' })
        Order    = $order
    }
}

function New-LinkPlan {
    param([string[]]$Targets, $GpoId, $Options)
    $infos     = Get-ContainerLinkInfoBatch -Targets $Targets
    $gpoIdText = if ($GpoId) { "$GpoId".ToLower() } else { '' }
    foreach ($t in $Targets) {
        $links   = @($infos[$t].Links)
        $already = $gpoIdText -and ($links | Where-Object { $_.GpoId -eq $gpoIdText })
        $order   = $Options.Order
        if ($order -and $order -gt ($links.Count + 1)) { $order = $null }   # past the end = bottom
        [pscustomobject]@{
            Action    = $(if ($already) { 'SKIP - already linked' } else { 'Link' })
            Target    = $t
            Enabled   = $Options.Enabled
            Enforced  = $Options.Enforced
            Order     = $order
            OrderText = $(if ($already) { '-' } elseif ($order) { "$order" } else { "Bottom ($($links.Count + 1))" })
        }
    }
}

function Show-LinkPlan {
    param($Plan)
    $Plan | Format-Table Action, Target, Enabled, Enforced, @{ n = 'LinkOrder'; e = { $_.OrderText } } -AutoSize | Out-Host
}

#endregion

#region ============================ LOOKUPS ============================

function Get-GpoLinkLocations {
    # -IncludeSites adds AD site links (view only; changes are limited to OUs and the domain root).
    param($Gpo, [switch]$IncludeSites)
    $guid = $Gpo.Id.ToString().ToLower()
    $objs = Get-ADObject -LDAPFilter "(&(|(objectClass=organizationalUnit)(objectClass=domainDNS))(gPLink=*$guid*))" `
        -SearchBase $DomainDN -SearchScope Subtree -Properties CanonicalName, gPLink, gPOptions @ad -ErrorAction Stop
    foreach ($o in $objs) {
        $info = Get-ContainerLinkInfo -Target $o.DistinguishedName -AdObject $o
        $link = $info.Links | Where-Object { $_.GpoId -eq $guid } | Select-Object -First 1
        if ($link) {
            [pscustomobject]@{
                Location  = $o.CanonicalName
                LinkOrder = $link.Order
                Enabled   = $link.Enabled
                Enforced  = $link.Enforced
                Target    = $o.DistinguishedName
            }
        }
    }
    if ($IncludeSites) {
        foreach ($r in (Get-SiteLinkRows | Where-Object { $_.GpoId -eq $guid })) {
            [pscustomobject]@{
                Location  = $r.Location
                LinkOrder = $r.LinkOrder
                Enabled   = $r.Enabled
                Enforced  = $r.Enforced
                Target    = $r.TargetDN
            }
        }
    }
}

function Get-SiteLinkRows {
    # GPO links on AD sites (Configuration partition). Read-only; parsed straight from gPLink.
    param($Inventory)
    if (-not $script:ConfigNC) { return }
    try {
        $sites = Get-ADObject -SearchBase "CN=Sites,$($script:ConfigNC)" -SearchScope OneLevel `
            -LDAPFilter '(&(objectClass=site)(gPLink=*))' -Properties gPLink @ad -ErrorAction Stop
    }
    catch {
        Write-LogError -Context 'Site link read' -ErrorRecord $_
        return
    }
    foreach ($s in $sites) {
        foreach ($l in (ConvertFrom-GpLink -GpLink $s.gPLink -Inventory $Inventory | Sort-Object Order)) {
            [pscustomobject]@{
                Location           = "Site: $($s.Name)"
                LinkOrder          = $l.Order
                GPO                = $l.DisplayName
                Enabled            = $l.Enabled
                Enforced           = $l.Enforced
                Status             = $l.Status
                InheritanceBlocked = $false
                TargetDN           = $s.DistinguishedName
                GpoId              = $l.GpoId
            }
        }
    }
}

function Show-OULinks {
    param([string]$Target, $Info)
    if (-not $Info) { $Info = Get-ContainerLinkInfo -Target $Target }
    $links = @($Info.Links)
    Write-Log -Level INFO -Message 'Viewed OU links' -Data @{ Target = $Target; Links = $links.Count }
    Write-Host "`n  Container          : $Target"
    Write-Host "  Inheritance blocked: $($Info.InheritanceBlocked)"
    if ($links.Count -eq 0) {
        Write-Host '  No GPOs are linked directly to this container.' -ForegroundColor Yellow
        return
    }
    $cols = @(@{ n = 'LinkOrder'; e = { $_.Order } }, @{ n = 'GPO'; e = { $_.DisplayName } }, 'Enabled', 'Enforced')
    $odd  = @($links | Where-Object { $_.Status -ne 'OK' })
    if ($odd.Count -gt 0) { $cols += 'Status' }
    $links | Format-Table $cols -AutoSize | Out-Host
    if ($odd.Count -gt 0) {
        Write-Host "  $($odd.Count) link(s) point to a deleted GPO or another domain - see Status." -ForegroundColor Yellow
    }
    Write-Host '  Link Order 1 = highest precedence (wins when settings conflict).' -ForegroundColor DarkGray
}

function Show-InheritedLinks {
    param([string]$Target)
    $inh   = Get-GPInheritance -Target $Target @gp -ErrorAction Stop
    $links = @($inh.InheritedGpoLinks | Sort-Object Order)
    Write-Log -Level INFO -Message 'Viewed inherited links' -Data @{ Target = $Target; Links = $links.Count }
    Write-Host "`n  Container          : $Target"
    Write-Host "  Inheritance blocked: $($inh.GpoInheritanceBlocked)"
    if ($links.Count -eq 0) {
        Write-Host '  No GPOs apply to this container.' -ForegroundColor Yellow
        return
    }
    $links | Select-Object @{ n = 'Precedence'; e = { $_.Order } }, @{ n = 'GPO'; e = { $_.DisplayName } }, Enforced,
                           @{ n = 'LinkedAt'; e = { $_.Target } } |
        Format-Table -AutoSize | Out-Host
    Write-Host '  Precedence 1 wins. Enforced links rank highest and still apply when inheritance is blocked.' -ForegroundColor DarkGray
}

#endregion

#region ============================ ROLLBACK ============================

function Get-LinkSignature {
    param($Links)
    (@($Links | Where-Object { $_ } | Sort-Object Order) | ForEach-Object { "$($_.GpoId):$($_.Enabled):$($_.Enforced)" }) -join '|'
}

function Show-LinkStateTable {
    param($Links)
    $Links = @($Links | Where-Object { $_ } | Sort-Object Order)
    if ($Links.Count -eq 0) { Write-Host '    (no links)' -ForegroundColor DarkGray; return }
    $Links | Format-Table @{ n = 'LinkOrder'; e = { $_.Order } }, @{ n = 'GPO'; e = { $_.DisplayName } }, Enabled, Enforced -AutoSize | Out-Host
}

function Save-RollbackPoint {
    param($Point)
    if (-not $Point) { return }
    try {
        $Point | Export-Clixml -Path (Join-Path $RollbackFolder "$($Point.ChangeId).xml") -Depth 6 -ErrorAction Stop
    }
    catch {
        Write-Host "  Could not update rollback point $($Point.ChangeId): $($_.Exception.Message)" -ForegroundColor Red
        Write-LogError -Context "Save rollback point $($Point.ChangeId)" -ErrorRecord $_
    }
}

function New-RollbackPoint {
    # Captures the BEFORE state of every OU about to change (batched). If it cannot be saved, it throws and nothing is changed.
    param([string]$Action, [string]$Description, [string[]]$Targets)
    $script:ChangeFailures  = 0
    $script:ChangeSuccesses = 0
    if ($DryRun) { $script:CurrentChangeId = 'DRYRUN'; return $null }

    $id    = '{0}-{1}' -f (Get-Date -Format 'yyyyMMdd-HHmmss'), ([guid]::NewGuid().ToString().Substring(0, 4))
    $uniq  = @($Targets | Where-Object { $_ } | Select-Object -Unique)
    $infos = Get-ContainerLinkInfoBatch -Targets $uniq
    $tgts  = @(foreach ($t in $uniq) {
        [pscustomobject]@{ Target = $t; Before = @($infos[$t].Links); After = @() }
    })
    $point = [pscustomobject]@{
        ChangeId    = $id
        Timestamp   = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        User        = $RunAsUser
        Computer    = $env:COMPUTERNAME
        SessionId   = $SessionId
        Domain      = $Domain
        Server      = $Server
        Action      = $Action
        Description = $Description
        Ticket      = $script:ChangeTicket
        Status      = 'InProgress'
        CreatedGpos = @()
        Targets     = @($tgts)
    }
    $point | Export-Clixml -Path (Join-Path $RollbackFolder "$id.xml") -Depth 6 -ErrorAction Stop
    $script:CurrentChangeId = $id
    foreach ($t in @($tgts)) { Save-LinkSnapshot -Target $t.Target -Links $t.Before }
    Write-Host "  Rollback point saved: $id" -ForegroundColor DarkGray
    Write-Log -Level CHANGE -Message "Rollback point created: $Description" -Data @{ Action = $Action; Targets = ($uniq -join '; ') }
    return $point
}

function Complete-RollbackPoint {
    # Records the final status and the AFTER state (one batched read) of a change set.
    param($Point)
    if (-not $Point) { $script:CurrentChangeId = ''; $script:ChangeTicket = ''; return }
    $Point.Status = if ($script:ChangeFailures -eq 0 -and $script:ChangeSuccesses -gt 0) { 'Completed' }
                    elseif ($script:ChangeSuccesses -eq 0 -and $script:ChangeFailures -gt 0) { 'Failed' }
                    elseif ($script:ChangeSuccesses -eq 0) { 'NoChanges' }
                    else { "Partial ($($script:ChangeFailures) failed)" }

    if ($Point.Status -eq 'NoChanges') {
        Remove-Item -Path (Join-Path $RollbackFolder "$($Point.ChangeId).xml") -Force -ErrorAction SilentlyContinue
        Write-Log -Level INFO -Message 'No changes were made - rollback point removed'
        $script:CurrentChangeId = ''
        $script:ChangeTicket    = ''
        return
    }

    try {
        $infos = Get-ContainerLinkInfoBatch -Targets @($Point.Targets | ForEach-Object { $_.Target })
        foreach ($t in @($Point.Targets)) { $t.After = @($infos[$t.Target].Links) }
    }
    catch { Write-LogError -Context 'After-state read' -ErrorRecord $_ }

    Save-RollbackPoint -Point $Point
    Write-Log -Level CHANGE -Message "Change set finished: $($Point.Status)" -Data @{ Successes = $script:ChangeSuccesses; Failures = $script:ChangeFailures }
    Write-Host "  Change ID: $($Point.ChangeId)   Status: $($Point.Status)   (undo with [R] Roll back)" -ForegroundColor Cyan
    $script:CurrentChangeId = ''
    $script:ChangeTicket    = ''
}

function Show-ChangeResult {
    # Verifies the final state on the DC using the after-state already read (no extra AD calls), then shows it.
    param($Point, [scriptblock]$Check, [string]$What)
    if (-not $Point -or $Point.Status -eq 'NoChanges') { return }
    $targets = @($Point.Targets)
    $failed  = @($targets | Where-Object { -not (& $Check $_) })
    if ($failed.Count -eq 0) {
        Write-Host "  Verified on $Server : $What ($($targets.Count) OU(s))." -ForegroundColor Green
        Write-Log -Level INFO -Message "Verified: $What" -Data @{ OUs = $targets.Count }
    }
    else {
        Write-Host "  NOT verified on $($failed.Count) of $($targets.Count) OU(s): $What" -ForegroundColor Red
        $failed | ForEach-Object { Write-Host "    $($_.Target)" -ForegroundColor Red }
        Write-Host '  Use [R] to roll back if needed.' -ForegroundColor Yellow
        Write-Log -Level ERROR -Message "Verification failed: $What" -Data @{ Failed = (($failed | ForEach-Object { $_.Target }) -join '; ') }
    }
    if ($targets.Count -le 3) {
        foreach ($t in $targets) { Write-Host "`n  $($t.Target)"; Show-LinkStateTable -Links $t.After }
    }
    else {
        Write-Host '  Use [V] to view any OU in detail.' -ForegroundColor DarkGray
    }
}

function Get-RollbackPoints {
    # Newest first; stops reading files once $Max matches are found (fast with many rollback points).
    param([int]$Max = 25)
    $found = 0
    foreach ($f in (Get-ChildItem -Path $RollbackFolder -Filter '*.xml' -File -ErrorAction SilentlyContinue | Sort-Object Name -Descending)) {
        if ($found -ge $Max) { break }
        try {
            $pt = Import-Clixml -Path $f.FullName -ErrorAction Stop
            if ($pt.Domain -eq $Domain) { $found++; $pt }
        }
        catch { Write-Log -Level WARN -Message "Could not read rollback file $($f.Name): $($_.Exception.Message)" }
    }
}

function Restore-OULinks {
    # Puts an OU's links back to the saved state: removes added links, re-adds removed links,
    # restores enabled/enforced, then restores the link order.
    param([string]$Target, $Desired)
    $Desired    = @($Desired | Where-Object { $_ } | Sort-Object Order)
    $current    = @(Get-LinkState -Target $Target)
    $desiredIds = @($Desired | ForEach-Object { "$($_.GpoId)" })
    $currentIds = @($current | ForEach-Object { "$($_.GpoId)" })

    if ((Get-LinkSignature $current) -eq (Get-LinkSignature $Desired)) {
        Write-Host "  $Target already matches the rollback point - nothing to do." -ForegroundColor DarkGray
        Write-Log -Level INFO -Message 'Rollback: OU already matches' -Data @{ Target = $Target }
        return
    }

    # 1) Remove links that were not there before
    foreach ($c in $current) {
        if ($desiredIds -notcontains "$($c.GpoId)") {
            [void](Invoke-Change -Description "Rollback: remove link '$($c.DisplayName)' from $Target" -LogAction 'Rollback-RemoveLink' `
                -LogGpo $c.DisplayName -LogTarget $Target -LogDetail "WasOrder=$($c.Order)" `
                -Action { Remove-GPLink -Guid ([guid]$c.GpoId) -Target $Target @gp })
        }
    }

    # 2) Re-add links that were removed (added at the bottom, order fixed in step 4)
    $relinked = @()
    foreach ($d in $Desired) {
        if ($currentIds -contains "$($d.GpoId)") { continue }
        if (-not (Get-GpoById -Id $d.GpoId)) {
            Write-Host "  GPO '$($d.DisplayName)' no longer exists - cannot re-link it to $Target." -ForegroundColor Red
            Write-Log -Level WARN -Message 'Rollback: GPO missing, cannot re-link' -Data @{ GPO = $d.DisplayName; GpoId = $d.GpoId; Target = $Target }
            $script:ChangeFailures++
            continue
        }
        $en  = if ($d.Enabled)  { 'Yes' } else { 'No' }
        $enf = if ($d.Enforced) { 'Yes' } else { 'No' }
        $ok  = Invoke-Change -Description "Rollback: re-link '$($d.DisplayName)' to $Target" -LogAction 'Rollback-Relink' `
            -LogGpo $d.DisplayName -LogTarget $Target -LogDetail "Enabled=$en; Enforced=$enf" `
            -Action { New-GPLink -Guid ([guid]$d.GpoId) -Target $Target -LinkEnabled $en -Enforced $enf @gp }
        if ($ok) { $relinked += "$($d.GpoId)" }
    }

    # 3) Restore enabled / enforced on links that stayed
    foreach ($d in $Desired) {
        $c = $current | Where-Object { "$($_.GpoId)" -eq "$($d.GpoId)" } | Select-Object -First 1
        if (-not $c) { continue }
        if ($c.Enabled -ne $d.Enabled -or $c.Enforced -ne $d.Enforced) {
            $en  = if ($d.Enabled)  { 'Yes' } else { 'No' }
            $enf = if ($d.Enforced) { 'Yes' } else { 'No' }
            [void](Invoke-Change -Description "Rollback: set '$($d.DisplayName)' on $Target to Enabled=$en, Enforced=$enf" `
                -LogAction 'Rollback-SetLinkOptions' -LogGpo $d.DisplayName -LogTarget $Target -LogDetail "Enabled=$en; Enforced=$enf" `
                -Action { Set-GPLink -Guid ([guid]$d.GpoId) -Target $Target -LinkEnabled $en -Enforced $enf @gp })
        }
    }

    # 4) Restore link order (only if it will differ after steps 1-2)
    $expected = @($currentIds | Where-Object { $desiredIds -contains $_ }) + @($relinked)
    $wanted   = @($desiredIds | Where-Object { $expected -contains $_ })
    if (($expected -join ',') -ne ($wanted -join ',')) {
        [void](Invoke-Change -Description "Rollback: restore link order on $Target" -LogAction 'Rollback-Reorder' -LogGpo '(multiple)' `
            -LogTarget $Target -LogDetail (($Desired | ForEach-Object { $_.DisplayName }) -join ' > ') -Action {
                $live = New-Object System.Collections.ArrayList
                Get-LinkState -Target $Target | ForEach-Object { [void]$live.Add("$($_.GpoId)") }
                $want = @($desiredIds | Where-Object { $live -contains $_ })
                for ($i = 0; $i -lt $want.Count; $i++) {
                    if ($live[$i] -ne $want[$i]) {
                        Set-GPLink -Guid ([guid]$want[$i]) -Target $Target -Order ($i + 1) @gp
                        $live.Remove($want[$i])
                        $live.Insert($i, $want[$i])
                    }
                }
            })
    }
}

function Invoke-Rollback {
    Write-Header 'Roll back a previous change'
    $points = @(Get-RollbackPoints -Max 25)
    if ($points.Count -eq 0) {
        Write-Host "  No rollback points found for $Domain in $RollbackFolder" -ForegroundColor Yellow
        return
    }
    Write-Host ''
    for ($i = 0; $i -lt $points.Count; $i++) {
        $pt = $points[$i]
        $tk = if ($pt.Ticket) { "[$($pt.Ticket)] " } else { '' }
        Write-Host ("  [{0,2}] {1}  {2}  {3,-18} {4,-22} {5}{6}" -f ($i + 1), $pt.ChangeId, $pt.Timestamp, $pt.Action, $pt.Status, $tk, $pt.Description)
    }
    $raw = Read-Host 'Number to roll back [Enter = 1 = most recent, C = cancel]'
    $raw = "$raw".Trim()
    if ($raw -match '^(c|cancel)$') { return }
    $n = 1
    if ($raw -ne '' -and (-not [int]::TryParse($raw, [ref]$n) -or $n -lt 1 -or $n -gt $points.Count)) {
        Write-Host '  Invalid choice.' -ForegroundColor Yellow
        return
    }
    $sel = $points[$n - 1]
    Write-Log -Level INFO -Message "Rollback selected: $($sel.ChangeId)" -Data @{ Action = $sel.Action; Status = $sel.Status }

    if ("$($sel.Status)" -like 'RolledBack*') {
        Write-Host "  This change was already rolled back ($($sel.Status))." -ForegroundColor Yellow
        if (-not (Read-YesNo 'Roll back again anyway?' -Default $false)) { return }
    }

    $targets = @($sel.Targets | Where-Object { $_ })
    $infos   = Get-ContainerLinkInfoBatch -Targets @($targets | ForEach-Object { $_.Target })
    Write-Host "`n  PLAN - roll back $($sel.ChangeId): $($sel.Description)" -ForegroundColor Cyan
    Write-Host "  Made by $($sel.User) on $($sel.Timestamp)"
    foreach ($t in $targets) {
        $current = @($infos[$t.Target].Links)
        Write-Host "`n  OU: $($t.Target)" -ForegroundColor White
        if ("$($sel.Status)" -eq 'InProgress') {
            Write-Host '  Note: this change never finished, so its after-state is unknown.' -ForegroundColor Yellow
        }
        elseif ((Get-LinkSignature $current) -ne (Get-LinkSignature $t.After)) {
            Write-Host '  WARNING: links on this OU changed after this change was made. Rollback will overwrite those later changes.' -ForegroundColor Yellow
            Write-Log -Level WARN -Message 'Rollback drift detected' -Data @{ Target = $t.Target }
        }
        Write-Host '  Current:' -ForegroundColor DarkGray
        Show-LinkStateTable -Links $current
        Write-Host '  Will be restored to:' -ForegroundColor Green
        Show-LinkStateTable -Links $t.Before
    }

    $createdGpos = @($sel.CreatedGpos | Where-Object { $_ })
    $deleteGpos  = $false
    if ($createdGpos.Count -gt 0) {
        Write-Host "`n  GPO(s) created by this change:" -ForegroundColor White
        $createdGpos | ForEach-Object { Write-Host "    $($_.Name)  {$($_.Id)}" }
        $deleteGpos = Read-YesNo 'Also DELETE these GPO(s)? A GPO backup is taken first' -Default $false
    }
    if ($targets.Count -eq 0 -and -not $deleteGpos) {
        Write-Host '  Nothing to roll back - this change only created a GPO and you chose to keep it.' -ForegroundColor Yellow
        return
    }
    if (-not (Confirm-HighImpact -Targets @($targets | ForEach-Object { $_.Target }) -GpoIds @($createdGpos | ForEach-Object { $_.Id }))) { return }
    if (-not (Confirm-Plan)) { return }

    $rb = New-RollbackPoint -Action 'Rollback' -Description "Rollback of $($sel.ChangeId) - $($sel.Description)" -Targets @($targets | ForEach-Object { $_.Target })
    try {
        foreach ($t in $targets) { Restore-OULinks -Target $t.Target -Desired $t.Before }
        if ($deleteGpos) {
            foreach ($cg in $createdGpos) {
                if (-not (Get-GpoById -Id $cg.Id)) { Write-Host "  GPO '$($cg.Name)' is already gone." -ForegroundColor Yellow; continue }
                $backedUp = Invoke-Change -Description "Back up GPO '$($cg.Name)' to $GpoBackupFolder" -LogAction 'Rollback-BackupGPO' `
                    -LogGpo $cg.Name -LogTarget $Domain -LogDetail "Restore with: Restore-GPO -BackupId <id> -Path $GpoBackupFolder" `
                    -Action { Backup-GPO -Guid ([guid]$cg.Id) -Path $GpoBackupFolder -Comment "Before rollback of $($sel.ChangeId)" @gp }
                if (-not $backedUp) { Write-Host "  Backup failed - GPO '$($cg.Name)' was NOT deleted." -ForegroundColor Red; continue }
                [void](Invoke-Change -Description "Delete GPO '$($cg.Name)'" -LogAction 'Rollback-DeleteGPO' -LogGpo $cg.Name `
                    -LogTarget $Domain -LogDetail "GpoId=$($cg.Id)" -Action { Remove-GPO -Guid ([guid]$cg.Id) @gp })
            }
            Clear-DataCache
        }
    }
    finally { Complete-RollbackPoint -Point $rb }

    if (-not $DryRun -and $rb) {
        $sel.Status = "RolledBack by $($rb.ChangeId) ($($rb.Status))"
        Save-RollbackPoint -Point $sel
        $verifyMap = @{}
        foreach ($t in $targets) { $verifyMap[$t.Target] = Get-LinkSignature $t.Before }
        Show-ChangeResult -Point $rb -What 'links restored to the rollback point' `
            -Check { param($t) (Get-LinkSignature $t.After) -eq $verifyMap[$t.Target] }
    }
}

#endregion

#region ============================ VIEW ACTIONS ============================

function Invoke-ViewOULinks {
    Write-Header 'GPO links on an OU (link order / precedence)'
    $ou = Select-OU -Purpose 'view' -Default $ManageOU
    if ($ou) { Show-OULinks -Target $ou }
}

function Invoke-ViewInherited {
    Write-Header 'Effective GPO precedence for an OU (includes inherited)'
    $ou = Select-OU -Purpose 'view' -Default $ManageOU
    if ($ou) { Show-InheritedLinks -Target $ou }
}

function Invoke-ViewGpoLocations {
    Write-Header 'Where is a GPO linked?'
    $gpo = Select-Gpo -Default $ExistingGpoName
    if (-not $gpo) { return }
    Write-Host "`n  GPO     : $($gpo.DisplayName)"
    Write-Host "  Status  : $($gpo.GpoStatus)"
    Write-Host "  Modified: $($gpo.ModificationTime)"
    $locs = @(Get-GpoLinkLocations -Gpo $gpo -IncludeSites)
    Write-Log -Level INFO -Message 'Viewed GPO link locations' -Data @{ GPO = $gpo.DisplayName; Links = $locs.Count }
    if ($locs.Count -eq 0) {
        Write-Host '  This GPO is not linked to any OU, site or the domain root.' -ForegroundColor Yellow
        return
    }
    $locs | Format-Table Location, LinkOrder, Enabled, Enforced -AutoSize | Out-Host
}

function Invoke-ViewAllGpos {
    Write-Header 'All GPOs with link counts'
    $sw      = [Diagnostics.Stopwatch]::StartNew()
    $inv     = Get-GpoInventory -Refresh
    $total   = @{}
    $enabled = @{}
    $orphans = 0
    $allLinks = @(foreach ($c in Get-LinkedContainers) { ConvertFrom-GpLink -GpLink $c.gPLink -Inventory $inv }) +
                @(Get-SiteLinkRows -Inventory $inv)
    foreach ($l in $allLinks) {
        if ($l.Status -eq 'Orphaned') { $orphans++; continue }
        $total[$l.GpoId] = [int]$total[$l.GpoId] + 1
        if ($l.Enabled) { $enabled[$l.GpoId] = [int]$enabled[$l.GpoId] + 1 }
    }
    $all = @($inv.Values | Sort-Object DisplayName |
        Select-Object DisplayName, GpoStatus,
                      @{ n = 'Links';        e = { [int]$total[$_.Id] } },
                      @{ n = 'EnabledLinks'; e = { [int]$enabled[$_.Id] } },
                      CreationTime, ModificationTime, Id)
    $unlinked = @($all | Where-Object { $_.Links -eq 0 }).Count
    Write-Log -Level INFO -Message 'Viewed all GPOs' -Data @{ Total = $all.Count; Unlinked = $unlinked; OrphanedLinks = $orphans; Ms = $sw.ElapsedMilliseconds }
    Write-Host "  Total GPOs: $($all.Count)   Unlinked: $unlinked   Links to deleted GPOs: $orphans   ($([math]::Round($sw.Elapsed.TotalSeconds, 1)) s)"
    if ($UseGridView) {
        $all | Out-GridView -Title "All GPOs in $Domain  (Links = OU/domain/site links incl. disabled)"
    }
    else {
        $all | Format-Table DisplayName, GpoStatus, Links, EnabledLinks, ModificationTime -AutoSize | Out-Host
    }
}

function Invoke-ExportLinkReport {
    Write-Header 'Full link report (every OU, domain and site link)'
    $sw         = [Diagnostics.Stopwatch]::StartNew()
    $inv        = Get-GpoInventory -Refresh
    $containers = @(Get-LinkedContainers | Sort-Object CanonicalName)
    $i = 0
    $rows = foreach ($c in $containers) {
        $i++
        # Progress only in the slower fallback mode (Write-Progress itself is slow in Windows PowerShell)
        if (-not $script:FastLinks -and ($i % 10 -eq 1)) {
            Write-Progress -Activity 'Reading GPO links' -Status $c.CanonicalName -PercentComplete (($i / [math]::Max($containers.Count, 1)) * 100)
        }
        try {
            $info = Get-ContainerLinkInfo -Target $c.DistinguishedName -AdObject $c -Inventory $inv
            foreach ($l in $info.Links) {
                [pscustomobject]@{
                    Location           = $c.CanonicalName
                    LinkOrder          = $l.Order
                    GPO                = $l.DisplayName
                    Enabled            = $l.Enabled
                    Enforced           = $l.Enforced
                    Status             = $l.Status
                    InheritanceBlocked = $info.InheritanceBlocked
                    TargetDN           = $c.DistinguishedName
                    GpoId              = $l.GpoId
                }
            }
        }
        catch {
            Write-Host "  Could not read $($c.DistinguishedName): $($_.Exception.Message)" -ForegroundColor Yellow
            Write-LogError -Context "Link report $($c.DistinguishedName)" -ErrorRecord $_
        }
    }
    if (-not $script:FastLinks) { Write-Progress -Activity 'Reading GPO links' -Completed }
    $rows    = @($rows) + @(Get-SiteLinkRows -Inventory $inv | Select-Object Location, LinkOrder, GPO, Enabled, Enforced, Status, InheritanceBlocked, TargetDN, GpoId)
    $orphans = @($rows | Where-Object { $_.Status -eq 'Orphaned' }).Count
    $file    = Join-Path $ReportFolder ("GPO_LinkReport_{0}.csv" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
    $rows | Export-Csv -Path $file -NoTypeInformation -Encoding UTF8
    Write-Log -Level INFO -Message 'Exported link report' -Data @{ File = $file; Links = $rows.Count; Containers = $containers.Count; OrphanedLinks = $orphans; Ms = $sw.ElapsedMilliseconds }
    Write-Host "  $($rows.Count) links across $($containers.Count) containers in $([math]::Round($sw.Elapsed.TotalSeconds, 1)) s." -ForegroundColor Green
    if ($orphans -gt 0) { Write-Host "  $orphans link(s) point to deleted GPOs (Status = Orphaned)." -ForegroundColor Yellow }
    Write-Host "  Saved: $file" -ForegroundColor Green
    if ($UseGridView -and $rows.Count -gt 0) { $rows | Out-GridView -Title 'GPO link report' }
}

#endregion

#region ============================ GPO MAP SNAPSHOT ============================

function Get-XText {
    # Text of a child element path, ignoring XML namespaces. Returns '' if missing.
    param($Node, [string[]]$Path)
    if (-not $Node) { return '' }
    $n = $Node.SelectSingleNode((($Path | ForEach-Object { "*[local-name()='$_']" }) -join '/'))
    if ($n) { return $n.InnerText.Trim() }
    return ''
}

function ConvertTo-CellText {
    # One line and Excel-safe: no line breaks, under the 32,767-character cell limit, no formula injection.
    param([string]$Text)
    $t = ("$Text" -replace '\s*[\r\n]+\s*', ' | ').Trim()
    if ($t.Length -gt 32000) { $t = $t.Substring(0, 32000) + ' ...[truncated - see RawXml]' }
    if ($t -match '^[=+@]') { $t = "'" + $t }
    return $t
}

function Test-KeepXmlAttribute {
    param($Attr)
    return ($Attr -and $Attr.Value -and $Attr.Name -notlike 'xmlns*' -and $Attr.Prefix -ne 'xsi' -and
            (@('clsid', 'uid', 'image', 'changed') -notcontains $Attr.LocalName))
}

function ConvertTo-FlatText {
    # Flattens an XML element into "Name=Value" pieces. Nested elements become "Parent.Child=Value", attributes "@attr=Value".
    param([System.Xml.XmlNode]$Node, [string[]]$Skip = @(), [string]$Prefix = '')
    foreach ($a in @($Node.Attributes)) {
        if (Test-KeepXmlAttribute $a) { "$Prefix@$($a.LocalName)=$($a.Value)" }
    }
    foreach ($c in $Node.ChildNodes) {
        if ($c.NodeType -ne [System.Xml.XmlNodeType]::Element -or $Skip -contains $c.LocalName) { continue }
        if ($c.SelectSingleNode('*')) {
            ConvertTo-FlatText -Node $c -Prefix "$Prefix$($c.LocalName)."
        }
        else {
            foreach ($a in @($c.Attributes)) {
                if (Test-KeepXmlAttribute $a) { "$Prefix$($c.LocalName).@$($a.LocalName)=$($a.Value)" }
            }
            $txt = $c.InnerText.Trim()
            if ($txt) { "$Prefix$($c.LocalName)=$txt" }
        }
    }
}

function Get-GpoSettingRows {
    # One row per setting from a GPO's XML report. Covers every extension type: administrative templates,
    # security settings, audit, scripts, firewall, software installation and preferences (one row per item).
    param($Root, [string]$GpoName, [string]$GpoId)
    $gppAction = @{ C = 'Create'; R = 'Replace'; U = 'Update'; D = 'Delete' }
    foreach ($scope in 'Computer', 'User') {
        $scopeNode = $Root.SelectSingleNode("*[local-name()='$scope']")
        if (-not $scopeNode) { continue }
        foreach ($ed in $scopeNode.SelectNodes("*[local-name()='ExtensionData']")) {
            $extName = Get-XText $ed 'Name'
            $ext     = $ed.SelectSingleNode("*[local-name()='Extension']")
            if (-not $ext) { continue }
            foreach ($item in $ext.ChildNodes) {
                if ($item.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }

                # Group Policy Preferences (drive maps, registry, files, tasks, ...): one row per item
                $props = $item.SelectNodes(".//*[local-name()='Properties']")
                if ($props.Count -gt 0) {
                    foreach ($p in $props) {
                        $owner  = $p.ParentNode
                        $action = $p.GetAttribute('action')
                        [pscustomobject]@{
                            GPO       = $GpoName
                            Scope     = $scope
                            Extension = $extName
                            Type      = $owner.LocalName
                            Path      = ''
                            Setting   = ConvertTo-CellText $owner.GetAttribute('name')
                            State     = $(if ($gppAction.ContainsKey($action)) { $gppAction[$action] } else { $action })
                            Value     = ConvertTo-CellText ((ConvertTo-FlatText -Node $p) -join '; ')
                            GpoId     = $GpoId
                        }
                    }
                    continue
                }

                # Everything else: pick the most readable name, flatten the rest into Value
                $setting = @((Get-XText $item 'Display', 'Name'), (Get-XText $item 'Name'), (Get-XText $item 'SubcategoryName'),
                             (Get-XText $item 'KeyName'), (Get-XText $item 'SystemAccessPolicyName'), (Get-XText $item 'KeyPath'),
                             (Get-XText $item 'GroupName', 'Name'), (Get-XText $item 'Command'), (Get-XText $item 'Path')) |
                           Where-Object { $_ } | Select-Object -First 1
                if (-not $setting) { $setting = $item.LocalName }
                $parts = @(ConvertTo-FlatText -Node $item -Skip @('Name', 'State', 'Explain', 'Supported', 'Category', 'Display'))
                $disp  = $item.SelectSingleNode("*[local-name()='Display']")
                if ($disp) { $parts += @(ConvertTo-FlatText -Node $disp -Skip @('Name') -Prefix 'Display.') }
                [pscustomobject]@{
                    GPO       = $GpoName
                    Scope     = $scope
                    Extension = $extName
                    Type      = $item.LocalName
                    Path      = ConvertTo-CellText (Get-XText $item 'Category')
                    Setting   = ConvertTo-CellText $setting
                    State     = Get-XText $item 'State'
                    Value     = ConvertTo-CellText ($parts -join '; ')
                    GpoId     = $GpoId
                }
            }
        }
    }
}

function Get-GpoApplyTo {
    # Security filtering: who the GPO applies to ("Apply Group Policy" permission). Deny entries are marked.
    param($Root)
    $names = foreach ($tp in $Root.SelectNodes(".//*[local-name()='TrusteePermissions']")) {
        if ((Get-XText $tp 'Standard') -notmatch 'Apply Group Policy') { continue }
        $type = $tp.SelectSingleNode(".//*[local-name()='PermissionType']")
        $who  = Get-XText $tp 'Trustee', 'Name'
        if (-not $who) { $who = Get-XText $tp 'Trustee', 'SID' }
        if ($type -and $type.InnerText -eq 'Deny') { "DENY: $who" } else { $who }
    }
    return (@($names | Where-Object { $_ } | Select-Object -Unique) -join '; ')
}

function Invoke-ExportGpoMap {
    Write-Header 'GPO map snapshot (every GPO, its settings and where it is linked)'
    $sw     = [Diagnostics.Stopwatch]::StartNew()
    $stamp  = Get-Date -Format 'yyyyMMdd_HHmmss'
    $base   = if ($MapFolder) { $MapFolder } else { $ReportFolder }
    $mapDir = Join-Path $base "GPO_Map_${Domain}_$stamp"
    $xmlDir = Join-Path $mapDir 'RawXml'
    New-Item -Path $mapDir -ItemType Directory -Force | Out-Null
    if ($MapIncludeSettings -and $MapSaveRawXml) { New-Item -Path $xmlDir -ItemType Directory -Force | Out-Null }

    $inv  = Get-GpoInventory -Refresh
    $gpos = @($inv.Values | Sort-Object DisplayName)
    Write-Host "  GPOs: $($gpos.Count)   Settings: $(if ($MapIncludeSettings) { 'included (reads each GPO report - this can take a while)' } else { 'skipped' })"
    Write-Log -Level INFO -Message 'GPO map started' -Data @{ GPOs = $gpos.Count; Settings = $MapIncludeSettings; Folder = $mapDir }

    # 1) Every link in the domain (one bulk read)
    $linkRows = @(foreach ($c in (Get-LinkedContainers | Sort-Object CanonicalName)) {
        try {
            $info = Get-ContainerLinkInfo -Target $c.DistinguishedName -AdObject $c -Inventory $inv
            foreach ($l in $info.Links) {
                [pscustomobject]@{
                    GPO                = $l.DisplayName
                    Location           = $c.CanonicalName
                    LinkOrder          = $l.Order
                    Enabled            = $l.Enabled
                    Enforced           = $l.Enforced
                    Status             = $l.Status
                    InheritanceBlocked = $info.InheritanceBlocked
                    TargetDN           = $c.DistinguishedName
                    GpoId              = $l.GpoId
                }
            }
        }
        catch { Write-LogError -Context "GPO map links $($c.DistinguishedName)" -ErrorRecord $_ }
    })
    $linkRows += @(Get-SiteLinkRows -Inventory $inv)
    $linksByGpo = @{}
    foreach ($r in $linkRows) {
        if (-not $linksByGpo.ContainsKey($r.GpoId)) { $linksByGpo[$r.GpoId] = New-Object System.Collections.ArrayList }
        [void]$linksByGpo[$r.GpoId].Add($r)
    }

    # 2) Each GPO: summary row + its settings
    $summary     = New-Object System.Collections.Generic.List[object]
    $settingRows = New-Object System.Collections.Generic.List[object]
    $errors      = 0
    for ($i = 0; $i -lt $gpos.Count; $i++) {
        $g = $gpos[$i]
        if ($MapIncludeSettings) {
            $left = if ($i -gt 0) { "  (about $([math]::Ceiling(($sw.Elapsed.TotalSeconds / $i) * ($gpos.Count - $i) / 60)) min left)" } else { '' }
            Write-Progress -Activity 'Mapping GPOs' -Status ("{0} of {1}: {2}{3}" -f ($i + 1), $gpos.Count, $g.DisplayName, $left) `
                -PercentComplete ([int](($i / [math]::Max($gpos.Count, 1)) * 100))
        }
        $links = if ($linksByGpo.ContainsKey($g.Id)) { @($linksByGpo[$g.Id] | Sort-Object Location) } else { @() }
        $row = [ordered]@{
            GPO              = $g.DisplayName
            GpoStatus        = $g.GpoStatus
            Links            = $links.Count
            EnabledLinks     = @($links | Where-Object { $_.Enabled }).Count
            LinkedTo         = ConvertTo-CellText (($links | ForEach-Object {
                                   "$($_.Location) [order $($_.LinkOrder)]$(if (-not $_.Enabled) { ' (disabled)' })$(if ($_.Enforced) { ' (enforced)' })"
                               }) -join '; ')
            AppliesTo        = ''
            WmiFilter        = ''
            ComputerSettings = ''
            UserSettings     = ''
            Empty            = ''
            GppPassword      = ''
            VersionMismatch  = ''
            ComputerVersion  = ''
            UserVersion      = ''
            Owner            = ''
            Created          = $g.CreationTime
            Modified         = $g.ModificationTime
            GpoId            = $g.Id
            ReportError      = ''
        }
        if ($MapIncludeSettings) {
            try {
                $xmlText = Get-GPOReport -Guid ([guid]$g.Id) -ReportType Xml @gp -ErrorAction Stop
                # Never write Group Policy Preference passwords (cpassword, MS14-025) to disk - redact and flag instead
                if ($xmlText -match 'cpassword="[^"]+"') {
                    $row.GppPassword = 'YES - remove (MS14-025)'
                    $xmlText = $xmlText -replace 'cpassword="[^"]*"', 'cpassword="[REDACTED]"'
                    Write-Log -Level WARN -Message 'GPP password found in GPO' -Data @{ GPO = $g.DisplayName; GpoId = $g.Id }
                }
                else { $row.GppPassword = 'No' }
                if ($MapSaveRawXml) {
                    $safe = ($g.DisplayName -replace '[\\/:*?"<>|]', '_')
                    if ($safe.Length -gt 80) { $safe = $safe.Substring(0, 80) }
                    [System.IO.File]::WriteAllText((Join-Path $xmlDir ("{0}_{1}.xml" -f $safe, $g.Id)), $xmlText, [System.Text.Encoding]::Unicode)
                }
                $root  = ([xml]$xmlText).DocumentElement
                $rows  = @(Get-GpoSettingRows -Root $root -GpoName $g.DisplayName -GpoId $g.Id)
                foreach ($r in $rows) { $settingRows.Add($r) }
                $cNode  = $root.SelectSingleNode("*[local-name()='Computer']")
                $uNode  = $root.SelectSingleNode("*[local-name()='User']")
                $cCount = @($rows | Where-Object { $_.Scope -eq 'Computer' }).Count
                $uCount = @($rows | Where-Object { $_.Scope -eq 'User' }).Count
                $cAd = Get-XText $cNode 'VersionDirectory'; $cSys = Get-XText $cNode 'VersionSysvol'
                $uAd = Get-XText $uNode 'VersionDirectory'; $uSys = Get-XText $uNode 'VersionSysvol'
                $row.AppliesTo        = ConvertTo-CellText (Get-GpoApplyTo -Root $root)
                $row.WmiFilter        = Get-XText $root 'FilterName'
                $row.ComputerSettings = $cCount
                $row.UserSettings     = $uCount
                $row.Empty            = $(if (($cCount + $uCount) -eq 0) { 'Yes' } else { 'No' })
                $row.VersionMismatch  = $(if ($cAd -ne $cSys -or $uAd -ne $uSys) { 'Yes' } else { 'No' })
                $row.ComputerVersion  = "AD $cAd / SYSVOL $cSys"
                $row.UserVersion      = "AD $uAd / SYSVOL $uSys"
                $row.Owner            = Get-XText $root 'SecurityDescriptor', 'Owner', 'Name'
            }
            catch {
                $errors++
                $row.ReportError = ConvertTo-CellText $_.Exception.Message
                Write-LogError -Context "GPO map report $($g.DisplayName)" -ErrorRecord $_
            }
        }
        $summary.Add([pscustomobject]$row)
    }
    if ($MapIncludeSettings) { Write-Progress -Activity 'Mapping GPOs' -Completed }

    # 3) Write the spreadsheet files (UTF-8 so Excel shows every character)
    $info = [pscustomobject][ordered]@{
        Snapshot         = $stamp
        Taken            = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Domain           = $Domain
        Server           = $Server
        TakenBy          = $RunAsUser
        GPOs             = $gpos.Count
        Links            = $linkRows.Count
        Settings         = $settingRows.Count
        SettingsIncluded = $MapIncludeSettings
        ReportErrors     = $errors
        Minutes          = [math]::Round($sw.Elapsed.TotalMinutes, 1)
    }
    $linkOut = @($linkRows | Select-Object GPO, Location, LinkOrder, Enabled, Enforced, Status, InheritanceBlocked, TargetDN, GpoId)
    $info     | Export-Csv -Path (Join-Path $mapDir '0_Snapshot_Info.csv') -NoTypeInformation -Encoding UTF8
    $summary  | Export-Csv -Path (Join-Path $mapDir '1_GPOs.csv')          -NoTypeInformation -Encoding UTF8
    $linkOut  | Export-Csv -Path (Join-Path $mapDir '2_Links.csv')         -NoTypeInformation -Encoding UTF8
    if ($MapIncludeSettings) {
        $settingRows | Export-Csv -Path (Join-Path $mapDir '3_Settings.csv') -NoTypeInformation -Encoding UTF8
    }

    # Optional single workbook (needs the ImportExcel module)
    $xlsx = $null
    if ($MapExcel) {
        if (Get-Module -ListAvailable -Name ImportExcel) {
            try {
                Import-Module ImportExcel -ErrorAction Stop
                $xlsx = Join-Path $mapDir "GPO_Map_${Domain}_$stamp.xlsx"
                $info    | Export-Excel -Path $xlsx -WorksheetName 'Info'  -AutoSize -BoldTopRow
                $summary | Export-Excel -Path $xlsx -WorksheetName 'GPOs'  -AutoFilter -FreezeTopRow -BoldTopRow
                $linkOut | Export-Excel -Path $xlsx -WorksheetName 'Links' -AutoSize -AutoFilter -FreezeTopRow -BoldTopRow
                if ($MapIncludeSettings -and $settingRows.Count -gt 0) {
                    $settingRows | Export-Excel -Path $xlsx -WorksheetName 'Settings' -AutoFilter -FreezeTopRow -BoldTopRow
                }
            }
            catch {
                Write-Host "  Could not build the .xlsx workbook: $($_.Exception.Message) (CSV files are fine)." -ForegroundColor Yellow
                Write-LogError -Context 'GPO map workbook' -ErrorRecord $_
                $xlsx = $null
            }
        }
        else {
            Write-Host '  Tip: install the ImportExcel module to also get a single .xlsx workbook. The CSV files open in Excel as-is.' -ForegroundColor DarkGray
        }
    }

    # 4) Summary
    $unlinked = @($summary | Where-Object { $_.Links -eq 0 }).Count
    $empty    = @($summary | Where-Object { $_.Empty -eq 'Yes' }).Count
    $mismatch = @($summary | Where-Object { $_.VersionMismatch -eq 'Yes' }).Count
    $gppPwd   = @($summary | Where-Object { $_.GppPassword -like 'YES*' }).Count
    Write-Host "`n  Snapshot saved: $mapDir" -ForegroundColor Green
    Write-Host "  GPOs: $($gpos.Count)   Links: $($linkRows.Count)   Settings: $($settingRows.Count)   Time: $([math]::Round($sw.Elapsed.TotalMinutes, 1)) min"
    Write-Host "  Unlinked GPOs: $unlinked$(if ($MapIncludeSettings) { "   Empty GPOs: $empty   AD/SYSVOL version mismatch: $mismatch" })"
    if ($errors -gt 0) { Write-Host "  $errors GPO report(s) could not be read - see the ReportError column." -ForegroundColor Yellow }
    if ($gppPwd -gt 0) { Write-Host "  SECURITY: $gppPwd GPO(s) contain GPP passwords (MS14-025). Values were redacted - see the GppPassword column." -ForegroundColor Red }
    Write-Host '  This snapshot holds your full GPO configuration - store it somewhere access-controlled.' -ForegroundColor DarkGray
    if ($xlsx) { Write-Host "  Workbook: $xlsx" -ForegroundColor Green }
    else       { Write-Host '  Open 1_GPOs.csv, 2_Links.csv and 3_Settings.csv in Excel.' -ForegroundColor DarkGray }
    Write-Log -Level INFO -Message 'GPO map finished' -Data @{
        Folder = $mapDir; GPOs = $gpos.Count; Links = $linkRows.Count; Settings = $settingRows.Count
        Errors = $errors; Unlinked = $unlinked; Empty = $empty; VersionMismatch = $mismatch; GppPasswords = $gppPwd; Ms = $sw.ElapsedMilliseconds
    }
    if (Read-YesNo 'Open the snapshot folder now?' -Default $true) { Invoke-Item -Path $mapDir }
}

#endregion

#region ============================ FSMO CHECK (read-only) ============================

function Test-TcpPort {
    # Read-only reachability test: opens and closes a TCP connection, sends no data.
    param([string]$ComputerName, [int]$Port, [int]$TimeoutMs = 2000)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($ComputerName, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) { return $false }
        $client.EndConnect($iar)
        return $true
    }
    catch { return $false }
    finally { $client.Close() }
}

function Get-FsmoDcFacts {
    # Read-only facts about one role holder (cached so a DC holding several roles is checked once).
    param([string]$HostName, [string]$DomainName, [hashtable]$Cache)
    if ($Cache.ContainsKey($HostName)) { return $Cache[$HostName] }
    $f = [ordered]@{ Site = ''; IPv4 = ''; OS = ''; GlobalCatalog = ''; Ldap389 = 'No'; RespondsToAD = 'No' }
    if (Test-TcpPort -ComputerName $HostName -Port 389) { $f.Ldap389 = 'Yes' }
    $dc = $null
    try {
        $dc = Get-ADDomainController -Identity $HostName -Server $HostName -ErrorAction Stop
        $f.RespondsToAD = 'Yes'
    }
    catch {
        # Holder did not answer - read its details from another DC in the domain instead
        try { $dc = Get-ADDomainController -Identity $HostName -Server $DomainName -ErrorAction Stop } catch { }
    }
    if ($dc) {
        $f.Site          = $dc.Site
        $f.IPv4          = $dc.IPv4Address
        $f.OS            = $dc.OperatingSystem
        $f.GlobalCatalog = $(if ($dc.IsGlobalCatalog) { 'Yes' } else { 'No' })
    }
    $obj = [pscustomobject]$f
    $Cache[$HostName] = $obj
    return $obj
}

function Get-TimeSource {
    # Read-only: asks a DC where it gets its time (w32tm query, no changes).
    param([string]$ComputerName)
    try {
        $out = (& w32tm.exe /query /computer:$ComputerName /source 2>&1 | Out-String).Trim()
        if ($LASTEXITCODE -ne 0 -or -not $out) { return "Unknown ($out)" }
        return $out
    }
    catch { return 'Unknown' }
}

function Invoke-ViewFsmoRoles {
    Write-Header 'FSMO role holders (read-only - no changes are made)'
    $sw      = [Diagnostics.Stopwatch]::StartNew()
    $forest  = Get-ADForest -Server $Server -ErrorAction Stop
    $domains = @($Domain)
    if (@($forest.Domains).Count -gt 1 -and (Read-YesNo "Check all $(@($forest.Domains).Count) domains in the forest?" -Default $true)) {
        $domains = @($forest.Domains | Sort-Object)
    }

    $recycleBin = $false
    try {
        $rb = Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'" -Server $Server -ErrorAction Stop
        $recycleBin = (@($rb.EnabledScopes).Count -gt 0)
    }
    catch { Write-LogError -Context 'FSMO check: Recycle Bin lookup' -ErrorRecord $_ }

    $cache = @{}
    $rows  = New-Object System.Collections.Generic.List[object]

    # --- Forest-wide roles (one of each per forest) ---
    $forestRoles = [ordered]@{ 'Schema Master' = 'SchemaMaster'; 'Domain Naming Master' = 'DomainNamingMaster' }
    foreach ($role in $forestRoles.Keys) {
        $prop   = $forestRoles[$role]
        $holder = $forest.$prop
        $facts  = Get-FsmoDcFacts -HostName $holder -DomainName $forest.RootDomain -Cache $cache
        $seen   = $null
        try { $seen = (Get-ADForest -Server $holder -ErrorAction Stop).$prop } catch { }
        $rows.Add([pscustomobject]@{
            Domain           = $forest.Name
            Scope            = 'Forest'
            Role             = $role
            Holder           = $holder
            Site             = $facts.Site
            IPv4             = $facts.IPv4
            OS               = $facts.OS
            GlobalCatalog    = $facts.GlobalCatalog
            Ldap389          = $facts.Ldap389
            RespondsToAD     = $facts.RespondsToAD
            AgreesWithHolder = $(if (-not $seen) { 'Unknown' } elseif ($seen -eq $holder) { 'Yes' } else { "NO - holder says $seen" })
            Notes            = ''
        })
    }

    # --- Domain-wide roles (one of each per domain) ---
    $domainRoles = [ordered]@{ 'PDC Emulator' = 'PDCEmulator'; 'RID Master' = 'RIDMaster'; 'Infrastructure Master' = 'InfrastructureMaster' }
    foreach ($d in $domains) {
        $srv = if ($d -eq $Domain) { $Server } else { $d }
        try {
            $dom = Get-ADDomain -Identity $d -Server $srv -ErrorAction Stop
            $dcs = @(Get-ADDomainController -Filter * -Server $srv -ErrorAction Stop)
        }
        catch {
            Write-Host "  Could not read domain $d : $($_.Exception.Message)" -ForegroundColor Red
            Write-LogError -Context "FSMO check: domain $d" -ErrorRecord $_
            continue
        }
        $allGc = (@($dcs | Where-Object { $_.IsGlobalCatalog }).Count -eq $dcs.Count)

        foreach ($role in $domainRoles.Keys) {
            $prop   = $domainRoles[$role]
            $holder = $dom.$prop
            $facts  = Get-FsmoDcFacts -HostName $holder -DomainName $d -Cache $cache
            $seen   = $null
            try { $seen = (Get-ADDomain -Identity $d -Server $holder -ErrorAction Stop).$prop } catch { }
            $notes = @()
            if ($role -eq 'PDC Emulator') {
                $src = Get-TimeSource -ComputerName $holder
                $notes += "Time source: $src"
                if ($src -match 'Local CMOS Clock|Free-running') { $notes += 'WARNING: PDC is not syncing time from a reliable source' }
            }
            if ($role -eq 'Infrastructure Master' -and $facts.GlobalCatalog -eq 'Yes' -and -not $allGc -and -not $recycleBin) {
                $notes += 'WARNING: on a Global Catalog while not all DCs are GCs (and Recycle Bin is off)'
            }
            $rows.Add([pscustomobject]@{
                Domain           = $d
                Scope            = 'Domain'
                Role             = $role
                Holder           = $holder
                Site             = $facts.Site
                IPv4             = $facts.IPv4
                OS               = $facts.OS
                GlobalCatalog    = $facts.GlobalCatalog
                Ldap389          = $facts.Ldap389
                RespondsToAD     = $facts.RespondsToAD
                AgreesWithHolder = $(if (-not $seen) { 'Unknown' } elseif ($seen -eq $holder) { 'Yes' } else { "NO - holder says $seen" })
                Notes            = ($notes -join '; ')
            })
        }
    }

    # --- Report ---
    $rows | Format-Table Domain, Role, Holder, Site, Ldap389, RespondsToAD, AgreesWithHolder -AutoSize | Out-Host
    foreach ($r in $rows) {
        if ($r.Notes) {
            $color = if ($r.Notes -match 'WARNING') { 'Yellow' } else { 'DarkGray' }
            Write-Host "  $($r.Role) ($($r.Domain)): $($r.Notes)" -ForegroundColor $color
        }
    }
    Write-Host "  AD Recycle Bin: $(if ($recycleBin) { 'Enabled' } else { 'Not enabled' })" -ForegroundColor DarkGray

    $issues = @($rows | Where-Object {
        $_.Ldap389 -ne 'Yes' -or $_.RespondsToAD -ne 'Yes' -or $_.AgreesWithHolder -ne 'Yes' -or $_.Notes -match 'WARNING'
    })
    if ($issues.Count -eq 0) {
        Write-Host "`n  All $($rows.Count) roles are held by DCs that respond, and the holders agree." -ForegroundColor Green
    }
    else {
        Write-Host "`n  $($issues.Count) role(s) need attention:" -ForegroundColor Yellow
        foreach ($r in $issues) {
            Write-Host "    $($r.Role) ($($r.Domain)) on $($r.Holder)" -ForegroundColor Yellow
            Write-Log -Level WARN -Message 'FSMO issue' -Data @{
                Role = $r.Role; Domain = $r.Domain; Holder = $r.Holder; Ldap389 = $r.Ldap389
                RespondsToAD = $r.RespondsToAD; Agrees = $r.AgreesWithHolder; Notes = $r.Notes
            }
        }
    }

    $file = Join-Path $ReportFolder ("FSMO_Roles_{0}.csv" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
    $rows | Export-Csv -Path $file -NoTypeInformation -Encoding UTF8
    Write-Host "  Saved: $file" -ForegroundColor Green
    Write-Log -Level INFO -Message 'FSMO check finished' -Data @{
        Domains = ($domains -join '; '); Roles = $rows.Count; Issues = $issues.Count; File = $file; Ms = $sw.ElapsedMilliseconds
    }
}

#endregion

#region ============================ CHANGE ACTIONS ============================

function Invoke-CreateAndLinkGpo {
    Write-Header 'Create a new GPO and link it to OU(s)'
    $name = Read-WithDefault -Prompt 'New GPO name' -Default $NewGpoName
    if (-not $name) { Write-Host '  No name given. Cancelled.' -ForegroundColor Yellow; return }
    $existing = @((Get-GpoInventory -Refresh).Values | Where-Object { $_.DisplayName -eq $name })
    if ($existing.Count -gt 0) {
        Write-Host "  A GPO named '$name' already exists. Use 'Link an existing GPO' instead." -ForegroundColor Yellow
        return
    }
    $comment     = Read-WithDefault -Prompt 'Comment / description' -Default $NewGpoComment
    $validStatus = 'AllSettingsEnabled', 'UserSettingsDisabled', 'ComputerSettingsDisabled', 'AllSettingsDisabled'
    $gpoStatus   = Read-WithDefault -Prompt "GPO status ($($validStatus -join ' | '))" -Default $NewGpoStatus
    if ($validStatus -notcontains $gpoStatus) {
        Write-Host "  Invalid status '$gpoStatus'. Cancelled." -ForegroundColor Red
        return
    }
    $gpoStatus = @($validStatus | Where-Object { $_ -eq $gpoStatus })[0]

    $plan = @()
    $opts = $null
    if (Read-YesNo 'Link the new GPO to OU(s) now?' -Default $true) {
        $targets = @(Select-OU -Purpose 'link the new GPO to' -Default $TargetOUs -Multiple)
        if ($targets.Count -eq 0) { return }
        $opts = Read-LinkOptions
        $plan = @(New-LinkPlan -Targets $targets -GpoId $null -Options $opts)
    }

    Write-Host "`n  PLAN" -ForegroundColor Cyan
    Write-Host "  Create GPO : $name"
    Write-Host "  Comment    : $comment"
    Write-Host "  Status     : $gpoStatus"
    if ($plan.Count -gt 0) { Show-LinkPlan -Plan $plan } else { Write-Host '  Links      : none (GPO is created unlinked)' }
    if (-not (Confirm-HighImpact -Targets @($plan | ForEach-Object { $_.Target }))) { return }
    if (-not (Confirm-Plan)) { return }

    $rbText = if ($plan.Count -gt 0) { "Create '$name' + link to $($plan.Count) OU(s)" } else { "Create '$name' (not linked)" }
    $rb = New-RollbackPoint -Action 'CreateAndLinkGPO' -Description $rbText -Targets @($plan | ForEach-Object { $_.Target })
    $newGpoId = $null
    try {
        $newParams = @{ Name = $name }
        if ($comment) { $newParams.Comment = $comment }
        $script:LastCreatedGpo = $null
        $created = Invoke-Change -Description "Create GPO '$name'" -LogAction 'CreateGPO' -LogGpo $name -LogTarget $Domain `
            -LogDetail "Comment=$comment" -Action { $script:LastCreatedGpo = New-GPO @newParams @gp }
        if (-not $created) { return }
        Clear-DataCache

        if ($script:LastCreatedGpo) {
            $newGpoId = $script:LastCreatedGpo.Id
            if ($rb) {
                $rb.CreatedGpos = @($rb.CreatedGpos | Where-Object { $_ }) + @([pscustomobject]@{ Id = $newGpoId.ToString(); Name = $name })
                Save-RollbackPoint -Point $rb
            }
        }

        if ($gpoStatus -ne 'AllSettingsEnabled') {
            [void](Invoke-Change -Description "Set GPO status to $gpoStatus" -LogAction 'SetGpoStatus' -LogGpo $name -LogTarget $Domain `
                -LogDetail $gpoStatus -Action { $script:LastCreatedGpo.GpoStatus = $gpoStatus })
        }

        foreach ($row in $plan) {
            $linkParams = @{ Target = $row.Target; LinkEnabled = $row.Enabled; Enforced = $row.Enforced }
            if ($row.Order) { $linkParams.Order = $row.Order }
            [void](Invoke-Change -Description "Link '$name' -> $($row.Target)" -LogAction 'LinkGPO' -LogGpo $name -LogTarget $row.Target `
                -LogDetail "Enabled=$($row.Enabled); Enforced=$($row.Enforced); Order=$($row.OrderText)" `
                -Action { if ($newGpoId) { New-GPLink -Guid $newGpoId @linkParams @gp } else { New-GPLink -Name $name @linkParams @gp } })
        }
    }
    finally { Complete-RollbackPoint -Point $rb }

    if ($newGpoId -and $plan.Count -eq 0) {
        Write-Host "  GPO '$name' created (not linked). Add its settings in Group Policy Management, then link it with Change > [2]." -ForegroundColor Green
    }
    elseif ($newGpoId) {
        $verifyId  = $newGpoId.ToString().ToLower()
        $verifyEn  = ($opts.Enabled -eq 'Yes')
        $verifyEnf = ($opts.Enforced -eq 'Yes')
        Show-ChangeResult -Point $rb -What "'$name' linked" -Check {
            param($t) @($t.After | Where-Object { $_.GpoId -eq $verifyId -and $_.Enabled -eq $verifyEn -and $_.Enforced -eq $verifyEnf }).Count -eq 1
        }
    }
}

function Invoke-LinkExistingGpo {
    Write-Header 'Link an existing GPO to OU(s)'
    $gpo = Select-Gpo -Default $ExistingGpoName
    if (-not $gpo) { return }
    $targets = @(Select-OU -Purpose "link '$($gpo.DisplayName)' to" -Default $TargetOUs -Multiple)
    if ($targets.Count -eq 0) { return }
    $opts = Read-LinkOptions
    $plan = @(New-LinkPlan -Targets $targets -GpoId $gpo.Id -Options $opts)

    Write-Host "`n  PLAN - link GPO: $($gpo.DisplayName)" -ForegroundColor Cyan
    Show-LinkPlan -Plan $plan
    $todo = @($plan | Where-Object { $_.Action -eq 'Link' })
    if ($todo.Count -eq 0) { Write-Host '  Nothing to do - already linked everywhere selected.' -ForegroundColor Yellow; return }
    if (-not (Confirm-HighImpact -Targets @($todo | ForEach-Object { $_.Target }) -GpoIds @("$($gpo.Id)"))) { return }
    if (-not (Confirm-Plan)) { return }

    $rb = New-RollbackPoint -Action 'LinkExistingGPO' -Description "Link '$($gpo.DisplayName)' to $($todo.Count) OU(s)" `
        -Targets @($todo | ForEach-Object { $_.Target })
    try {
        foreach ($row in $todo) {
            $linkParams = @{ Target = $row.Target; LinkEnabled = $row.Enabled; Enforced = $row.Enforced }
            if ($row.Order) { $linkParams.Order = $row.Order }
            [void](Invoke-Change -Description "Link '$($gpo.DisplayName)' -> $($row.Target)" -LogAction 'LinkGPO' -LogGpo $gpo.DisplayName `
                -LogTarget $row.Target -LogDetail "Enabled=$($row.Enabled); Enforced=$($row.Enforced); Order=$($row.OrderText)" `
                -Action { New-GPLink -Guid $gpo.Id @linkParams @gp })
        }
    }
    finally { Complete-RollbackPoint -Point $rb }

    $verifyId  = $gpo.Id.ToString().ToLower()
    $verifyEn  = ($opts.Enabled -eq 'Yes')
    $verifyEnf = ($opts.Enforced -eq 'Yes')
    Show-ChangeResult -Point $rb -What "'$($gpo.DisplayName)' linked" -Check {
        param($t) @($t.After | Where-Object { $_.GpoId -eq $verifyId -and $_.Enabled -eq $verifyEn -and $_.Enforced -eq $verifyEnf }).Count -eq 1
    }
}

function Invoke-ChangeLinkOrder {
    Write-Header 'Change link order (precedence) on an OU'
    $ou = Select-OU -Purpose 'reorder' -Default $ManageOU
    if (-not $ou) { return }
    $info  = Get-ContainerLinkInfo -Target $ou
    $links = @($info.Links)
    Show-OULinks -Target $ou -Info $info
    if ($links.Count -lt 2) { Write-Host '  Need at least 2 linked GPOs to change the order.' -ForegroundColor Yellow; return }
    if (@($links | Where-Object { $_.Status -ne 'OK' }).Count -gt 0) {
        Write-Host '  Note: links to deleted / other-domain GPOs cannot be moved by the GPO cmdlets. Moving other links may still work.' -ForegroundColor Yellow
    }

    Write-Host '  [1] Move one GPO to a new position'
    Write-Host '  [2] Set a new full order'
    Write-Host '  [B] Back'
    $choice = "$(Read-Host 'Choose')".Trim().ToUpper()

    $newList = New-Object System.Collections.ArrayList
    $links | ForEach-Object { [void]$newList.Add($_) }

    switch ($choice) {
        '1' {
            $from = Read-Number -Prompt 'Current LinkOrder of the GPO to move' -Min 1 -Max $links.Count
            if (-not $from) { return }
            $to = Read-Number -Prompt "New LinkOrder for '$($links[$from - 1].DisplayName)'" -Min 1 -Max $links.Count
            if (-not $to -or $to -eq $from) { Write-Host '  No change.' -ForegroundColor Yellow; return }
            $item = $newList[$from - 1]
            $newList.RemoveAt($from - 1)
            $newList.Insert($to - 1, $item)
        }
        '2' {
            Write-Host '  Enter the current LinkOrder numbers in the order you want, e.g. 3,1,2'
            Write-Host '  Any numbers you leave out keep their relative order after the ones you list.'
            $raw    = Read-Host 'New order'
            $tokens = @("$raw" -split '[,\s]+' | Where-Object { $_ -ne '' })
            if ($tokens.Count -eq 0) { Write-Host '  No change.' -ForegroundColor Yellow; return }
            $picked = @()
            foreach ($t in $tokens) {
                $n = 0
                if (-not [int]::TryParse($t, [ref]$n) -or $n -lt 1 -or $n -gt $links.Count) {
                    Write-Host "  '$t' is not a valid LinkOrder. Cancelled." -ForegroundColor Red; return
                }
                if ($picked -contains $n) { Write-Host "  $n is listed twice. Cancelled." -ForegroundColor Red; return }
                $picked += $n
            }
            $newList.Clear()
            foreach ($n in $picked) { [void]$newList.Add($links[$n - 1]) }
            for ($i = 0; $i -lt $links.Count; $i++) {
                if ($picked -notcontains ($i + 1)) { [void]$newList.Add($links[$i]) }
            }
        }
        default { return }
    }

    $preview = foreach ($i in 0..($newList.Count - 1)) {
        [pscustomobject]@{
            NewOrder = $i + 1
            OldOrder = $newList[$i].Order
            Moved    = $(if ($newList[$i].Order -ne ($i + 1)) { '*' } else { '' })
            GPO      = $newList[$i].DisplayName
        }
    }
    if (@($preview | Where-Object { $_.Moved }).Count -eq 0) { Write-Host '  Order is unchanged.' -ForegroundColor Yellow; return }

    Write-Host "`n  PLAN - new link order on $ou   (* = moved)" -ForegroundColor Cyan
    $preview | Format-Table NewOrder, OldOrder, Moved, GPO -AutoSize | Out-Host
    if (-not (Confirm-HighImpact -Targets @($ou))) { return }
    if (-not (Confirm-Plan)) { return }

    $rb = New-RollbackPoint -Action 'ReorderLinks' -Description "Reorder links on $ou" -Targets @($ou)
    try {
        # Safety: stop if someone changed this OU's links after you viewed them.
        if ($rb -and (Get-LinkSignature $links) -ne (Get-LinkSignature $rb.Targets[0].Before)) {
            Write-Host '  The links on this OU changed since you viewed them. Nothing was changed - please run this again.' -ForegroundColor Yellow
            Write-Log -Level WARN -Message 'Aborted: OU changed between plan and apply' -Data @{ Target = $ou }
            return
        }
        $orderText = ($newList | ForEach-Object { $_.DisplayName }) -join ' > '
        [void](Invoke-Change -Description "Apply new link order on $ou" -LogAction 'ReorderLinks' -LogGpo '(multiple)' `
            -LogTarget $ou -LogDetail $orderText -Action {
                # Place each GPO top-down; only writes where the position actually differs.
                $current = New-Object System.Collections.ArrayList
                $links | ForEach-Object { [void]$current.Add("$($_.GpoId)") }
                for ($i = 0; $i -lt $newList.Count; $i++) {
                    $wantId = "$($newList[$i].GpoId)"
                    if ($current[$i] -ne $wantId) {
                        Set-GPLink -Guid ([guid]$wantId) -Target $ou -Order ($i + 1) @gp
                        $current.Remove($wantId)
                        $current.Insert($i, $wantId)
                    }
                }
            })
    }
    finally { Complete-RollbackPoint -Point $rb }

    $verifyOrder = ($newList | ForEach-Object { "$($_.GpoId)" }) -join ','
    Show-ChangeResult -Point $rb -What 'new link order' -Check {
        param($t) (@($t.After | Sort-Object Order | ForEach-Object { "$($_.GpoId)" }) -join ',') -eq $verifyOrder
    }
}

function Invoke-SetLinkOptions {
    Write-Header 'Enable/disable or enforce a GPO link on an OU'
    $ou = Select-OU -Purpose 'change link options on' -Default $ManageOU
    if (-not $ou) { return }
    $info  = Get-ContainerLinkInfo -Target $ou
    $links = @($info.Links)
    Show-OULinks -Target $ou -Info $info
    if ($links.Count -eq 0) { return }

    $n = Read-Number -Prompt 'LinkOrder of the GPO to change' -Min 1 -Max $links.Count
    if (-not $n) { return }
    $link = $links[$n - 1]
    if ($link.Status -ne 'OK') {
        Write-Host "  That link points to a deleted / other-domain GPO and can't be changed with the GPO cmdlets." -ForegroundColor Yellow
        return
    }
    $en   = Read-YesNo "Link enabled? (currently $($link.Enabled))" -Default $link.Enabled
    $enf  = Read-YesNo "Enforced? (currently $($link.Enforced))"    -Default $link.Enforced
    if ($en -eq $link.Enabled -and $enf -eq $link.Enforced) { Write-Host '  No change.' -ForegroundColor Yellow; return }

    $enText  = if ($en)  { 'Yes' } else { 'No' }
    $enfText = if ($enf) { 'Yes' } else { 'No' }
    Write-Host "`n  PLAN" -ForegroundColor Cyan
    Write-Host "  GPO     : $($link.DisplayName)"
    Write-Host "  OU      : $ou"
    Write-Host "  Enabled : $($link.Enabled) -> $en"
    Write-Host "  Enforced: $($link.Enforced) -> $enf"
    if (-not (Confirm-HighImpact -Targets @($ou) -GpoIds @("$($link.GpoId)"))) { return }
    if (-not (Confirm-Plan)) { return }

    $rb = New-RollbackPoint -Action 'SetLinkOptions' -Description "Set '$($link.DisplayName)' Enabled=$enText Enforced=$enfText on $ou" -Targets @($ou)
    try {
        # Safety: stop if someone changed this OU's links after you viewed them.
        if ($rb -and (Get-LinkSignature $links) -ne (Get-LinkSignature $rb.Targets[0].Before)) {
            Write-Host '  The links on this OU changed since you viewed them. Nothing was changed - please run this again.' -ForegroundColor Yellow
            Write-Log -Level WARN -Message 'Aborted: OU changed between plan and apply' -Data @{ Target = $ou }
            return
        }
        [void](Invoke-Change -Description "Set '$($link.DisplayName)' on $ou : Enabled=$enText, Enforced=$enfText" `
            -LogAction 'SetLinkOptions' -LogGpo $link.DisplayName -LogTarget $ou -LogDetail "Enabled=$enText; Enforced=$enfText" `
            -Action { Set-GPLink -Guid ([guid]$link.GpoId) -Target $ou -LinkEnabled $enText -Enforced $enfText @gp })
    }
    finally { Complete-RollbackPoint -Point $rb }

    $verifyId = "$($link.GpoId)"
    Show-ChangeResult -Point $rb -What "'$($link.DisplayName)' Enabled=$enText Enforced=$enfText" -Check {
        param($t) @($t.After | Where-Object { $_.GpoId -eq $verifyId -and $_.Enabled -eq $en -and $_.Enforced -eq $enf }).Count -eq 1
    }
}

function Invoke-RemoveGpoLink {
    Write-Header 'Remove a GPO link (the GPO itself is NOT deleted)'
    $gpo = Select-Gpo -Default $ExistingGpoName
    if (-not $gpo) { return }
    $locs = @(Get-GpoLinkLocations -Gpo $gpo)
    if ($locs.Count -eq 0) { Write-Host '  This GPO is not linked anywhere.' -ForegroundColor Yellow; return }

    $selected = @()
    if ($UseGridView) {
        $selected = @($locs | Out-GridView -Title "Select link(s) of '$($gpo.DisplayName)' to remove (Ctrl+Click for multiple)" -OutputMode Multiple)
    }
    else {
        for ($i = 0; $i -lt $locs.Count; $i++) { Write-Host ("  [{0}] {1}" -f ($i + 1), $locs[$i].Location) }
        $raw = "$(Read-Host 'Numbers to remove (comma separated) or A for all')".Trim()
        if ($raw -match '^(a|all)$') { $selected = $locs }
        else {
            $nums = @($raw -split '[,\s]+' | Where-Object { $_ -match '^\d+$' } | ForEach-Object { [int]$_ } |
                      Where-Object { $_ -ge 1 -and $_ -le $locs.Count } | Sort-Object -Unique)
            $selected = @($nums | ForEach-Object { $locs[$_ - 1] })
        }
    }
    if ($selected.Count -eq 0) { Write-Host '  Nothing selected. Cancelled.' -ForegroundColor Yellow; return }

    Write-Host "`n  PLAN - remove links of: $($gpo.DisplayName)" -ForegroundColor Cyan
    $selected | Format-Table Location, LinkOrder, Enabled, Enforced -AutoSize | Out-Host
    if (-not (Confirm-HighImpact -Targets @($selected | ForEach-Object { $_.Target }) -GpoIds @("$($gpo.Id)"))) { return }
    if (-not (Confirm-Plan)) { return }

    $rb = New-RollbackPoint -Action 'RemoveLink' -Description "Remove '$($gpo.DisplayName)' from $($selected.Count) OU(s)" `
        -Targets @($selected | ForEach-Object { $_.Target })
    try {
        foreach ($loc in $selected) {
            [void](Invoke-Change -Description "Remove link '$($gpo.DisplayName)' from $($loc.Location)" -LogAction 'RemoveLink' `
                -LogGpo $gpo.DisplayName -LogTarget $loc.Target -LogDetail "WasOrder=$($loc.LinkOrder)" `
                -Action { Remove-GPLink -Guid $gpo.Id -Target $loc.Target @gp })
        }
    }
    finally { Complete-RollbackPoint -Point $rb }

    $verifyId = $gpo.Id.ToString().ToLower()
    Show-ChangeResult -Point $rb -What "'$($gpo.DisplayName)' link removed" -Check {
        param($t) @($t.After | Where-Object { $_.GpoId -eq $verifyId }).Count -eq 0
    }
}

#endregion

#region ============================ MENUS ============================

function Show-Banner {
    Write-Header 'GPO MASTER'
    Write-Host "  Running as : $RunAsUser"
    Write-Host "  Domain     : $Domain"
    Write-Host "  DC (server): $Server$(if ($script:ServerIsRODC) { '  (READ-ONLY DC - view only)' })"
    Write-Host "  Link reads : $(if ($script:FastLinks) { 'Fast (verified against Get-GPInheritance)' } else { 'Standard (Get-GPInheritance)' })"
    Write-Host "  Dry run    : $DryRun" -ForegroundColor $(if ($DryRun) { 'Yellow' } else { 'Gray' })
    Write-Host "  Tickets    : $(if ($RequireChangeTicket) { 'Required for every change' } else { 'Optional (press Enter to skip)' })"
    Write-Host "  Session ID : $SessionId"
    Write-Host "  Log file   : $LogFile"
    Write-Host "  Rollbacks  : $RollbackFolder"
}

function Start-ViewMode {
    while ($true) {
        Write-Header 'VIEW MODE (read-only)'
        Write-Host '  [1] GPO links on an OU (link order / precedence)'
        Write-Host '  [2] Effective (inherited) GPO precedence for an OU'
        Write-Host '  [3] Where is a GPO linked?'
        Write-Host '  [4] All GPOs with link counts (find unlinked GPOs)'
        Write-Host '  [5] Export full link report to CSV'
        Write-Host '  [6] GPO map snapshot - every GPO, its settings and links (for Excel)'
        Write-Host '  [7] FSMO roles - who holds each role and is it healthy'
        Write-Host '  [B] Back to mode selection'
        $c = "$(Read-Host 'Choose')".Trim().ToUpper()
        if ($c -eq 'B') { break }
        Write-Log -Level DEBUG -Message "View menu choice: $c"
        try {
            switch ($c) {
                '1'     { Invoke-ViewOULinks }
                '2'     { Invoke-ViewInherited }
                '3'     { Invoke-ViewGpoLocations }
                '4'     { Invoke-ViewAllGpos }
                '5'     { Invoke-ExportLinkReport }
                '6'     { Invoke-ExportGpoMap }
                '7'     { Invoke-ViewFsmoRoles }
                default { Write-Host '  Invalid choice.' -ForegroundColor Yellow }
            }
        }
        catch {
            Write-Host "  ERROR: $($_.Exception.Message)" -ForegroundColor Red
            Write-LogError -Context "View option $c" -ErrorRecord $_
        }
    }
}

function Start-ChangeMode {
    Write-Header 'CHANGE MODE'
    if ($script:ServerIsRODC) {
        Write-Host "  $Server is a read-only DC - changes are not possible. Set `$Server to a writable DC (or leave it blank)." -ForegroundColor Red
        Write-Log -Level WARN -Message 'Change mode blocked: server is an RODC'
        return
    }
    $isDA = Test-DomainAdmin
    Write-Log -Level INFO -Message 'Entered change mode' -Data @{ DomainAdmin = "$isDA" }
    if ($isDA -eq $true) {
        Write-Host '  Domain Admins membership confirmed.' -ForegroundColor Green
    }
    elseif ($isDA -eq $false) {
        Write-Host "  WARNING: you are not in Domain Admins for $Domain." -ForegroundColor Yellow
        Write-Host '  Changes will fail unless you have Enterprise Admin or delegated GPO rights.' -ForegroundColor Yellow
        Write-Log -Level WARN -Message 'User is not in Domain Admins'
        if (-not (Read-YesNo 'Continue anyway?' -Default $false)) { return }
    }
    else {
        Write-Host '  Could not verify Domain Admins membership - continuing.' -ForegroundColor DarkGray
    }

    # Pre-flight: creating a GPO writes to the DC's SYSVOL over SMB.
    $sysvol = "\\$Server\SYSVOL\$Domain\Policies"
    if (Test-Path -Path $sysvol) {
        Write-Host "  SYSVOL reachable on $Server." -ForegroundColor Green
    }
    else {
        Write-Host "  WARNING: cannot reach $sysvol - creating GPOs will fail until SMB access to the DC works." -ForegroundColor Yellow
        Write-Log -Level WARN -Message 'SYSVOL not reachable' -Data @{ Path = $sysvol }
    }

    while ($true) {
        Write-Header "CHANGE MODE$(if ($DryRun) { ' (DRY RUN - nothing will be applied)' })"
        Write-Host '  [1] Create a new GPO and link it to OU(s)'
        Write-Host '  [2] Link an existing GPO to OU(s)'
        Write-Host '  [3] Change link order (precedence) on an OU'
        Write-Host '  [4] Enable/disable or enforce a link'
        Write-Host '  [5] Remove a GPO link from OU(s)'
        Write-Host '  [R] Roll back a previous change'
        Write-Host '  [V] View links on an OU'
        Write-Host '  [B] Back to mode selection'
        $c = "$(Read-Host 'Choose')".Trim().ToUpper()
        if ($c -eq 'B') { break }
        Write-Log -Level DEBUG -Message "Change menu choice: $c"
        try {
            switch ($c) {
                '1'     { Invoke-CreateAndLinkGpo }
                '2'     { Invoke-LinkExistingGpo }
                '3'     { Invoke-ChangeLinkOrder }
                '4'     { Invoke-SetLinkOptions }
                '5'     { Invoke-RemoveGpoLink }
                'R'     { Invoke-Rollback }
                'V'     { Invoke-ViewOULinks }
                default { Write-Host '  Invalid choice.' -ForegroundColor Yellow }
            }
        }
        catch {
            Write-Host "  ERROR: $($_.Exception.Message)" -ForegroundColor Red
            Write-LogError -Context "Change option $c" -ErrorRecord $_
        }
    }
}

#endregion

#region ============================ MAIN ============================

# --- Environment checks (corporate PCs often run AppLocker/WDAC, which forces Constrained Language mode) ---
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    Write-Host "PowerShell is running in $($ExecutionContext.SessionState.LanguageMode) mode (AppLocker/WDAC policy)." -ForegroundColor Red
    Write-Host 'Sign this script with your code-signing certificate, or run it from a path your policy allows.' -ForegroundColor Yellow
    return
}
if ($PSVersionTable.PSEdition -eq 'Core' -or $PSVersionTable.PSVersion.Major -lt 5) {
    Write-Host "This script needs Windows PowerShell 5.1 (PowerShell ISE). Current: $($PSVersionTable.PSVersion) $($PSVersionTable.PSEdition)" -ForegroundColor Red
    return
}

# --- Logging setup first, so everything after it is logged ---
$SessionId       = ([guid]::NewGuid().ToString()).Substring(0, 8)
$SessionStart    = Get-Date
$RunAsUser       = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$LogsFolder      = Join-Path $LogFolder 'Logs'
$SnapshotFolder  = Join-Path $LogFolder 'Snapshots'
$ReportFolder    = Join-Path $LogFolder 'Reports'
$RollbackFolder  = Join-Path $LogFolder 'Rollback'
$GpoBackupFolder = Join-Path $RollbackFolder 'GpoBackups'
foreach ($folder in $LogsFolder, $SnapshotFolder, $ReportFolder, $RollbackFolder, $GpoBackupFolder) {
    if (-not (Test-Path $folder)) { New-Item -Path $folder -ItemType Directory -Force | Out-Null }
}
$LogFile       = Join-Path $LogsFolder ("GPOMaster_{0}.log"   -f (Get-Date -Format 'yyyyMMdd'))
$JsonLogFile   = Join-Path $LogsFolder ("GPOMaster_{0}.jsonl" -f (Get-Date -Format 'yyyyMMdd'))
$ChangeLogPath = Join-Path $LogsFolder 'GPOMaster_ChangeLog.csv'
# An older change log without the Ticket column is archived, so new rows always line up with the header.
if ((Test-Path $ChangeLogPath) -and ((Get-Content -Path $ChangeLogPath -TotalCount 1) -notmatch '"Ticket"')) {
    Rename-Item -Path $ChangeLogPath -NewName ("GPOMaster_ChangeLog_archived_{0}.csv" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
}
if ('DEBUG', 'INFO', 'WARN', 'ERROR' -notcontains $LogLevel) { $LogLevel = 'INFO' }
$script:ChangeFailures   = 0
$script:ChangeSuccesses  = 0
$script:CurrentChangeId  = ''
$script:FastLinks        = $false
$script:GpLinkReversed   = $true
$script:GpoInventory     = $null
$script:GpoInventoryTime = $null
$script:OuCache          = $null
$script:OuCacheTime      = $null
$script:ServerIsRODC     = $false
$script:LastCreatedGpo   = $null
$script:ChangeTicket     = ''
$script:ConfigNC         = ''
$script:DcOuDN           = ''
$script:ProtectedGpoIds  = @{                    # Well-known GUIDs, identical in every domain
    '31b2f340-016d-11d2-945f-00c04fb984f9' = 'Default Domain Policy'
    '6ac1786c-016f-11d2-945f-00c04fb984f9' = 'Default Domain Controllers Policy'
}

Write-Log -Level INFO -Message 'Session starting' -Data @{
    Computer  = $env:COMPUTERNAME
    Host      = $Host.Name
    PSVersion = "$($PSVersionTable.PSVersion)"
    Script    = "$PSCommandPath"
    DryRun    = $DryRun
}

try {
    Import-Module GroupPolicy     -ErrorAction Stop
    Import-Module ActiveDirectory -ErrorAction Stop
}
catch {
    Write-Host "Missing module: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "Install RSAT 'Group Policy Management Tools' and 'AD DS and AD LDS Tools', then run again." -ForegroundColor Yellow
    Write-LogError -Context 'Module import' -ErrorRecord $_
    return
}

# Multi-domain forest: if no domain/DC is set, let the user pick which domain to work in.
if (-not $Domain -and -not $Server) {
    try {
        $forestDomains = @((Get-ADForest -Current LoggedOnUser -ErrorAction Stop).Domains | Sort-Object)
        if ($forestDomains.Count -gt 1) {
            $myDomain = (Get-ADDomain -Current LoggedOnUser -ErrorAction Stop).DNSRoot
            Write-Host "`n  Domains in this forest:" -ForegroundColor Cyan
            for ($i = 0; $i -lt $forestDomains.Count; $i++) {
                Write-Host ("  [{0}] {1}{2}" -f ($i + 1), $forestDomains[$i], $(if ($forestDomains[$i] -eq $myDomain) { '  (yours)' }))
            }
            $raw  = "$(Read-Host "Which domain? [1-$($forestDomains.Count), Enter = $myDomain]")".Trim()
            $pick = 0
            if ([int]::TryParse($raw, [ref]$pick) -and $pick -ge 1 -and $pick -le $forestDomains.Count) { $Domain = $forestDomains[$pick - 1] }
        }
    }
    catch { Write-LogError -Context 'Forest domain list' -ErrorRecord $_ }
}

try {
    $lookup = @{}
    if ($Domain) { $lookup.Identity = $Domain }
    if ($Server) { $lookup.Server = $Server } elseif ($Domain) { $lookup.Server = $Domain }
    if ($lookup.Count -eq 0) { $lookup.Current = 'LoggedOnUser' }
    $DomainObj = Get-ADDomain @lookup -ErrorAction Stop
}
catch {
    Write-Host "Could not reach the domain: $($_.Exception.Message)" -ForegroundColor Red
    Write-LogError -Context 'Domain lookup' -ErrorRecord $_
    return
}

if (-not $Domain) { $Domain = $DomainObj.DNSRoot }
if (-not $Server) { $Server = $DomainObj.PDCEmulator }
$DomainDN = $DomainObj.DistinguishedName

# Pre-flight: make sure $Server is a DC of $Domain, use its full name, and note if it is read-only.
try {
    $DcObj  = Get-ADDomainController -Identity $Server -Server $Server -ErrorAction Stop
    if ($DcObj.Domain -ne $Domain) {
        Write-Host "  $Server is a DC of '$($DcObj.Domain)', not '$Domain'. Fix `$Server or `$Domain at the top of the script." -ForegroundColor Red
        Write-Log -Level ERROR -Message 'Server/domain mismatch' -Data @{ Server = $Server; ServerDomain = $DcObj.Domain; Domain = $Domain }
        return
    }
    $Server              = $DcObj.HostName
    $script:ServerIsRODC = [bool]$DcObj.IsReadOnly
}
catch {
    Write-Host "Could not contact domain controller '$Server': $($_.Exception.Message)" -ForegroundColor Red
    Write-LogError -Context 'DC lookup' -ErrorRecord $_
    return
}

$gp = @{ Domain = $Domain; Server = $Server }   # splat for GroupPolicy cmdlets
$ad = @{ Server = $Server }                     # splat for ActiveDirectory cmdlets
$script:DcOuDN   = "OU=Domain Controllers,$DomainDN"
try   { $script:ConfigNC = (Get-ADRootDSE -Server $Server -ErrorAction Stop).configurationNamingContext }
catch { Write-LogError -Context 'RootDSE lookup (site links unavailable)' -ErrorRecord $_ }
Write-Log -Level INFO -Message 'Connected' -Data @{ Domain = $Domain; Server = $Server; DomainDN = $DomainDN; RODC = $script:ServerIsRODC; Site = $DcObj.Site }

Test-FastLinkParsing
Remove-OldLogFiles

try {
    try { Stop-Transcript -ErrorAction SilentlyContinue | Out-Null } catch { }
    Start-Transcript -Path (Join-Path $LogsFolder ("GPOMaster_Transcript_{0}_{1}.log" -f (Get-Date -Format 'yyyyMMdd_HHmmss'), $SessionId)) -ErrorAction Stop | Out-Null
}
catch {
    Write-Host "  Transcript could not start: $($_.Exception.Message)" -ForegroundColor Yellow
    Write-LogError -Context 'Start transcript' -ErrorRecord $_
}

try {
    Show-Banner
    while ($true) {
        Write-Header 'SELECT MODE'
        Write-Host '  [1] View     - read-only, no changes'
        Write-Host '  [2] Change   - create GPOs, link, reorder, enforce, remove links'
        Write-Host '  [R] Rollback - undo a previous change (Enter = most recent)'
        Write-Host '  [F] Refresh  - re-read the GPO and OU lists'
        Write-Host '  [Q] Quit'
        $m = "$(Read-Host 'Choose')".Trim().ToUpper()
        if ($m -eq 'Q') { break }
        Write-Log -Level INFO -Message "Mode selected: $m"
        switch ($m) {
            '1'     { Start-ViewMode }
            '2'     { Start-ChangeMode }
            'R'     {
                try { Invoke-Rollback }
                catch {
                    Write-Host "  ERROR: $($_.Exception.Message)" -ForegroundColor Red
                    Write-LogError -Context 'Rollback' -ErrorRecord $_
                }
            }
            'F'     {
                Clear-DataCache
                Write-Host '  GPO and OU lists will be re-read on next use.' -ForegroundColor Green
                Write-Log -Level INFO -Message 'Caches cleared by user'
            }
            default { Write-Host '  Invalid choice.' -ForegroundColor Yellow }
        }
    }
}
catch {
    Write-LogError -Context 'Unhandled error' -ErrorRecord $_
    throw
}
finally {
    Write-Log -Level INFO -Message 'Session ended' -Data @{ Minutes = [math]::Round(((Get-Date) - $SessionStart).TotalMinutes, 1) }
    Write-Host "`n  Log file   : $LogFile" -ForegroundColor DarkGray
    Write-Host "  Change log : $ChangeLogPath" -ForegroundColor DarkGray
    Write-Host "  Rollbacks  : $RollbackFolder" -ForegroundColor DarkGray
    try { Stop-Transcript | Out-Null } catch { }
}

#endregion
