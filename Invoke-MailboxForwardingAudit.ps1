#Requires -Version 5.1
<#
.SYNOPSIS
    Audits Microsoft 365 mailbox forwarding: addresses set on the mailbox, and inbox
    rules that forward or redirect mail, with the external ones called out.

.DESCRIPTION
    Reads two CSV exports, Get-Mailbox and Get-InboxRule (see README.md for the
    one-liners), and prints every mailbox that sends mail somewhere else, every rule that
    does the same, and every rule that deletes the evidence afterwards.

.PARAMETER MailboxCsv
    Path to the Get-Mailbox export.

.PARAMETER RuleCsv
    Optional path to the Get-InboxRule export. Without it only mailbox-level forwarding
    is checked.

.PARAMETER InternalDomains
    Domains to treat as internal, for example contoso.com and contoso.onmicrosoft.com.
    Default: the domain of each mailbox's own primary address.

.PARAMETER OutCsv
    Optional path for a findings CSV.

.PARAMETER Html
    Optional path for a standalone HTML report.

.PARAMETER SelfTest
    Runs the built-in checks against an embedded fixture and exits.

.EXAMPLE
    .\Invoke-MailboxForwardingAudit.ps1 -MailboxCsv .\mailboxes.csv -RuleCsv .\rules.csv -InternalDomains contoso.com

.NOTES
    Exit codes: 0 = nothing forwarded externally, 2 = warnings, 3 = at least one critical finding.
#>
[CmdletBinding()]
param(
    [string]$MailboxCsv,
    [string]$RuleCsv,
    [string[]]$InternalDomains = @(),
    [string]$OutCsv,
    [string]$Html,
    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'

function Get-RowValue {
    param($Row, [string[]]$Names)
    foreach ($name in $Names) {
        $property = $Row.PSObject.Properties | Where-Object { $_.Name -eq $name } | Select-Object -First 1
        if ($null -ne $property) {
            $value = [string]$property.Value
            if (-not [string]::IsNullOrWhiteSpace($value)) { return $value.Trim() }
        }
    }
    return ''
}

function ConvertTo-Flag {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    return ($Value.Trim() -in @('True', 'TRUE', 'true', '1', 'Yes'))
}

function Get-AddressDomain {
    param([string]$Address)
    if ([string]::IsNullOrWhiteSpace($Address)) { return '' }
    $text = $Address.Trim()
    if ($text -match '<([^>]+)>') { $text = $Matches[1] }
    if ($text -match '@([^@\s]+)$') { return $Matches[1].ToLower().TrimEnd('.') }
    return ''
}

function Split-Addresses {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return @() }
    $text = $Value.Trim().Trim('{', '}')
    $items = $text -split '[,;]'
    $result = @()
    foreach ($item in $items) {
        $clean = $item.Trim().Trim('"', "'", '{', '}')
        if (-not [string]::IsNullOrWhiteSpace($clean) -and $clean -ne '{}') { $result += $clean }
    }
    return $result
}

function Test-ExternalAddress {
    param([string]$Address, [string[]]$Internal)
    $domain = Get-AddressDomain $Address
    if ([string]::IsNullOrWhiteSpace($domain)) { return $false }
    return ($Internal -notcontains $domain)
}

function Read-Mailboxes {
    param([string]$Path)

    $rows = Import-Csv -LiteralPath $Path
    $mailboxes = New-Object System.Collections.ArrayList

    foreach ($row in $rows) {
        $identity = Get-RowValue $row @('Identity', 'DisplayName', 'Name', 'UserPrincipalName')
        $primary = Get-RowValue $row @('PrimarySmtpAddress', 'WindowsEmailAddress', 'EmailAddresses')
        if ([string]::IsNullOrWhiteSpace($identity)) { continue }

        [void]$mailboxes.Add([pscustomobject]@{
            Identity        = $identity
            PrimaryAddress  = $primary
            ForwardSmtp     = Get-RowValue $row @('ForwardingSmtpAddress', 'ForwardSmtpAddress')
            ForwardMailbox  = Get-RowValue $row @('ForwardingAddress', 'ForwardMailbox')
            KeepCopy        = ConvertTo-Flag (Get-RowValue $row @('DeliverToMailboxAndForward', 'DeliverToMailboxAndForwardEnabled'))
        })
    }
    return $mailboxes
}

function Read-Rules {
    param([string]$Path)

    $rows = Import-Csv -LiteralPath $Path
    $rules = New-Object System.Collections.ArrayList

    foreach ($row in $rows) {
        $mailbox = Get-RowValue $row @('Mailbox', 'Identity', 'MailboxOwner', 'UserPrincipalName')
        $name = Get-RowValue $row @('RuleName', 'Name')
        if ([string]::IsNullOrWhiteSpace($mailbox) -or [string]::IsNullOrWhiteSpace($name)) { continue }

        [void]$rules.Add([pscustomobject]@{
            Mailbox      = $mailbox
            RuleName     = $name
            Enabled      = ConvertTo-Flag (Get-RowValue $row @('Enabled', 'IsEnabled'))
            ForwardTo    = Split-Addresses (Get-RowValue $row @('ForwardTo', 'ForwardingSmtpAddress'))
            RedirectTo   = Split-Addresses (Get-RowValue $row @('RedirectTo', 'RedirectToRecipients'))
            ForwardAs    = Split-Addresses (Get-RowValue $row @('ForwardAsAttachmentTo', 'ForwardAsAttachmentToRecipients'))
            DeleteMessage = ConvertTo-Flag (Get-RowValue $row @('DeleteMessage', 'DeleteMessageEnabled'))
        })
    }
    return $rules
}

function Invoke-Audit {
    param($Mailboxes, $Rules, [string[]]$Internal)

    $findings = New-Object System.Collections.ArrayList

    foreach ($mailbox in $Mailboxes) {
        $domains = @($Internal)
        $own = Get-AddressDomain $mailbox.PrimaryAddress
        if (-not [string]::IsNullOrWhiteSpace($own)) { $domains += $own }
        $domains = @($domains | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)

        $forward = $mailbox.ForwardSmtp
        if (-not [string]::IsNullOrWhiteSpace($forward)) {
            $external = Test-ExternalAddress $forward $domains
            $copy = ''
            if ($mailbox.KeepCopy) { $copy = ' A copy also stays in the mailbox, so the user never sees the forward in their inbox.' }
            [void]$findings.Add([pscustomobject]@{
                Severity = 'CRITICAL'
                Code     = if ($external) { 'EXTERNAL_FORWARD' } else { 'INTERNAL_FORWARD' }
                Target   = $mailbox.Identity
                Message  = ('Mailbox forwards to {0}.{1}' -f $forward, $copy)
            })
            if ($external -and $mailbox.KeepCopy) {
                [void]$findings.Add([pscustomobject]@{
                    Severity = 'CRITICAL'
                    Code     = 'FORWARD_WITH_COPY'
                    Target   = $mailbox.Identity
                    Message  = 'External forward with "keep a copy" enabled: the classic hidden exfiltration setup'
                })
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($mailbox.ForwardMailbox)) {
            $external = Test-ExternalAddress $mailbox.ForwardMailbox $domains
            [void]$findings.Add([pscustomobject]@{
                Severity = if ($external) { 'CRITICAL' } else { 'INFO' }
                Code     = if ($external) { 'EXTERNAL_FORWARD' } else { 'INTERNAL_FORWARD' }
                Target   = $mailbox.Identity
                Message  = ('Mailbox forwarding address is {0}' -f $mailbox.ForwardMailbox)
            })
        }
    }

    foreach ($rule in $Rules) {
        if (-not $rule.Enabled) { continue }

        $domains = @($Internal)
        $own = Get-AddressDomain $rule.Mailbox
        if (-not [string]::IsNullOrWhiteSpace($own)) { $domains += $own }

        $destinations = @()
        foreach ($item in $rule.ForwardTo) { $destinations += ('forward to {0}' -f $item) }
        foreach ($item in $rule.RedirectTo) { $destinations += ('redirect to {0}' -f $item) }
        foreach ($item in $rule.ForwardAs) { $destinations += ('forward as attachment to {0}' -f $item) }
        if ($destinations.Count -eq 0) { continue }

        $externalTargets = @()
        foreach ($address in ($rule.ForwardTo + $rule.RedirectTo + $rule.ForwardAs)) {
            if (Test-ExternalAddress $address $domains) { $externalTargets += $address }
        }

        $delete = ''
        if ($rule.DeleteMessage) { $delete = ' The rule also deletes the original, so nothing is left in the mailbox to notice.' }

        if ($externalTargets.Count -gt 0) {
            [void]$findings.Add([pscustomobject]@{
                Severity = 'CRITICAL'
                Code     = 'RULE_FORWARD_EXTERNAL'
                Target   = ('{0} / {1}' -f $rule.Mailbox, $rule.RuleName)
                Message  = ('Enabled inbox rule {0}.{1}' -f (($destinations -join '; ')), $delete)
            })
        }
        else {
            [void]$findings.Add([pscustomobject]@{
                Severity = 'WARNING'
                Code     = 'RULE_FORWARD_INTERNAL'
                Target   = ('{0} / {1}' -f $rule.Mailbox, $rule.RuleName)
                Message  = ('Enabled inbox rule {0}.{1}' -f (($destinations -join '; ')), $delete)
            })
        }
    }

    $rank = @{ CRITICAL = 3; WARNING = 2; INFO = 1 }
    return [pscustomobject]@{
        Mailboxes = $Mailboxes.Count
        Rules     = $Rules.Count
        Findings  = @($findings | Sort-Object @{ Expression = { $rank[$_.Severity] }; Descending = $true }, Target, Code)
    }
}

function Get-ExitCode {
    param($Findings)
    if (($Findings | Where-Object { $_.Severity -eq 'CRITICAL' }).Count -gt 0) { return 3 }
    if (($Findings | Where-Object { $_.Severity -eq 'WARNING' }).Count -gt 0) { return 2 }
    return 0
}

function Write-Report {
    param($Result, [string]$Source)

    Write-Host ('=' * 78)
    Write-Host ' Mailbox forwarding audit'
    Write-Host ('=' * 78)
    Write-Host (' Source  : {0}' -f $Source)
    Write-Host (' Time    : {0}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm'))
    Write-Host (' Scope   : {0} mailbox(es), {1} inbox rule(s)' -f $Result.Mailboxes, $Result.Rules)
    Write-Host ''

    Write-Host ' Findings'
    if ($Result.Findings.Count -eq 0) {
        Write-Host '   None. No mailbox or rule forwards mail anywhere.'
    }
    else {
        foreach ($finding in $Result.Findings) {
            Write-Host ('   [{0}] {1}  {2}' -f $finding.Severity, $finding.Code, $finding.Target)
            Write-Host ('      {0}' -f $finding.Message)
        }
    }
    Write-Host ''
    Write-Host (' Result: {0} finding(s); exit code {1}' -f $Result.Findings.Count, (Get-ExitCode $Result.Findings))
}

function Write-HtmlReport {
    param($Result, [string]$Path, [string]$Source)

    $style = @'
<style>
 body { font-family: -apple-system, "Segoe UI", Roboto, Arial, sans-serif; margin: 0; padding: 32px; background: #f6f7f9; color: #1d232b; }
 h1 { font-size: 22px; margin: 0 0 4px; }
 .meta { color: #5b6773; font-size: 13px; margin-bottom: 24px; }
 table { border-collapse: collapse; width: 100%; background: #fff; border: 1px solid #e2e6ea; }
 th, td { padding: 8px 12px; text-align: left; font-size: 13px; border-bottom: 1px solid #eef1f4; vertical-align: top; }
 th { background: #f0f3f6; font-size: 12px; text-transform: uppercase; color: #5b6773; }
 td.critical { color: #b3261e; font-weight: 600; }
 td.warning { color: #a86400; }
 td.info { color: #3a7bbf; }
</style>
'@

    $rank = @{ CRITICAL = 3; WARNING = 2; INFO = 1 }
    $rows = $Result.Findings | Sort-Object @{ Expression = { $rank[$_.Severity] }; Descending = $true }, Target | ForEach-Object {
        [pscustomobject]@{ Severity = $_.Severity; Code = $_.Code; Target = $_.Target; Message = $_.Message }
    }

    $header = @"
<h1>Mailbox forwarding audit</h1>
<div class="meta">$Source &middot; $(Get-Date -Format 'yyyy-MM-dd HH:mm') &middot; $($Result.Mailboxes) mailboxes &middot; $($Result.Rules) rules &middot; $($Result.Findings.Count) findings</div>
"@

    if ($rows) {
        $table = $rows | ConvertTo-Html -Fragment
        $table = $table -replace '<td>CRITICAL</td>', '<td class="critical">CRITICAL</td>'
        $table = $table -replace '<td>WARNING</td>', '<td class="warning">WARNING</td>'
        $table = $table -replace '<td>INFO</td>', '<td class="info">INFO</td>'
        $body = $header + $table
    }
    else {
        $body = $header + '<p>No findings.</p>'
    }

    $document = "<!DOCTYPE html><html lang=`"en`"><head><meta charset=`"utf-8`"><title>Mailbox forwarding audit</title>$style</head><body>$body</body></html>"
    Set-Content -LiteralPath $Path -Value $document -Encoding UTF8
}

function Invoke-SelfTest {
    $script:checks = 0
    $script:failures = 0

    function Assert($name, $condition) {
        $script:checks++
        if ($condition) { Write-Host ('PASS  {0}' -f $name) }
        else { $script:failures++; Write-Host ('FAIL  {0}' -f $name) }
    }

    $mailboxFixture = @'
Identity,PrimarySmtpAddress,ForwardingSmtpAddress,ForwardingAddress,DeliverToMailboxAndForward
ahmed@contoso.com,ahmed@contoso.com,backup@external.example,,False
sara@contoso.com,sara@contoso.com,,archive@contoso.com,False
mona@contoso.com,mona@contoso.com,,,False
kareem@contoso.com,kareem@contoso.com,drop@external.example,,True
nada@contoso.com,nada@contoso.com,,,
'@

    $ruleFixture = @'
Mailbox,RuleName,Enabled,ForwardTo,RedirectTo,ForwardAsAttachmentTo,DeleteMessage
ahmed@contoso.com,Send to personal,True,{ahmed.private@external.example},,,False
mona@contoso.com,Finance to colleague,True,{sara@contoso.com},,,False
nada@contoso.com,Old rule,False,{old@external.example},,,False
kareem@contoso.com,Hide and forward,True,,{drop@external.example},,True
'@

    $mailboxTemp = [System.IO.Path]::GetTempFileName()
    $ruleTemp = [System.IO.Path]::GetTempFileName()
    try {
        Set-Content -LiteralPath $mailboxTemp -Value $mailboxFixture -Encoding UTF8
        Set-Content -LiteralPath $ruleTemp -Value $ruleFixture -Encoding UTF8

        $mailboxes = Read-Mailboxes -Path $mailboxTemp
        $rules = Read-Rules -Path $ruleTemp
        Assert 'mailboxes are read' ($mailboxes.Count -eq 5)
        Assert 'rules are read' ($rules.Count -eq 4)
        Assert 'rule addresses are split' ($rules[0].ForwardTo.Count -eq 1)
        Assert 'delete flag parsed' ($rules[3].DeleteMessage -eq $true)
        Assert 'domain helper' ((Get-AddressDomain 'User@Contoso.COM') -eq 'contoso.com')

        $result = Invoke-Audit -Mailboxes $mailboxes -Rules $rules -Internal @('contoso.com')
        $codes = $result.Findings | ForEach-Object { $_.Code }

        Assert 'external mailbox forward found' (($result.Findings | Where-Object { $_.Code -eq 'EXTERNAL_FORWARD' -and $_.Target -eq 'ahmed@contoso.com' }).Count -eq 1)
        Assert 'internal forward is not critical' (($result.Findings | Where-Object { $_.Target -eq 'sara@contoso.com' }).Severity -eq 'INFO')
        Assert 'hidden copy flagged' (($result.Findings | Where-Object { $_.Code -eq 'FORWARD_WITH_COPY' -and $_.Target -eq 'kareem@contoso.com' }).Count -eq 1)
        Assert 'external rule found' (($result.Findings | Where-Object { $_.Code -eq 'RULE_FORWARD_EXTERNAL' }).Count -eq 2)
        Assert 'delete-after-forward mentioned' ((($result.Findings | Where-Object { $_.Code -eq 'RULE_FORWARD_EXTERNAL' -and $_.Target -like 'kareem*' }).Message) -match 'deletes the original')
        Assert 'internal rule is a warning' (($result.Findings | Where-Object { $_.Code -eq 'RULE_FORWARD_INTERNAL' }).Count -eq 1)
        Assert 'disabled rule ignored' (-not ($result.Findings | Where-Object { $_.Target -like 'nada*' -and $_.Code -like 'RULE_*' }))
        Assert 'clean mailbox not flagged' (($result.Findings | Where-Object { $_.Target -eq 'mona@contoso.com' }).Count -eq 0)
        Assert 'critical exit code' ((Get-ExitCode $result.Findings) -eq 3)
        Assert 'findings sorted critical first' ($result.Findings[0].Severity -eq 'CRITICAL')

        $cleanBoxes = @([pscustomobject]@{
            Identity = 'clean@contoso.com'; PrimaryAddress = 'clean@contoso.com'
            ForwardSmtp = ''; ForwardMailbox = ''; KeepCopy = $false
        })
        $clean = Invoke-Audit -Mailboxes $cleanBoxes -Rules @() -Internal @('contoso.com')
        Assert 'clean mailbox has no findings' ($clean.Findings.Count -eq 0)
        Assert 'clean mailbox exits 0' ((Get-ExitCode $clean.Findings) -eq 0)

        $htmlPath = [System.IO.Path]::GetTempFileName() + '.html'
        Write-HtmlReport -Result $result -Path $htmlPath -Source 'selftest'
        Assert 'html report written' ((Test-Path $htmlPath) -and ((Get-Content -LiteralPath $htmlPath -Raw) -match '<table'))
        Remove-Item -LiteralPath $htmlPath -ErrorAction SilentlyContinue
    }
    finally {
        Remove-Item -LiteralPath $mailboxTemp -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $ruleTemp -ErrorAction SilentlyContinue
    }

    Write-Host ''
    Write-Host ('{0} checks, {1} failure(s)' -f $script:checks, $script:failures)
    if ($script:failures -gt 0) { exit 1 }
    exit 0
}

if ($SelfTest) {
    Invoke-SelfTest
}

if ([string]::IsNullOrWhiteSpace($MailboxCsv)) {
    Write-Host 'error: -MailboxCsv is required (or use -SelfTest)'
    exit 1
}

$mailboxes = Read-Mailboxes -Path $MailboxCsv
if ($mailboxes.Count -eq 0) {
    Write-Host ('error: no mailboxes found in {0}. Expected a CSV from Get-Mailbox.' -f $MailboxCsv)
    exit 1
}

$rules = @()
if (-not [string]::IsNullOrWhiteSpace($RuleCsv)) {
    $rules = Read-Rules -Path $RuleCsv
}

$result = Invoke-Audit -Mailboxes $mailboxes -Rules $rules -Internal $InternalDomains
Write-Report -Result $result -Source ($MailboxCsv + $(if ($RuleCsv) { ' + ' + $RuleCsv } else { '' }))

if ($OutCsv) {
    $result.Findings | Select-Object Severity, Code, Target, Message | Export-Csv -LiteralPath $OutCsv -NoTypeInformation -Encoding UTF8
    Write-Host (' Wrote findings to {0}' -f $OutCsv)
}
if ($Html) {
    Write-HtmlReport -Result $result -Path $Html -Source $MailboxCsv
    Write-Host (' Wrote HTML report to {0}' -f $Html)
}

exit (Get-ExitCode $result.Findings)
