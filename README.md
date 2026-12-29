# mailbox-forwarding-audit

A PowerShell script that reads a Microsoft 365 mailbox export and an inbox-rule export,
then lists every mailbox that sends mail somewhere else and every rule that does the
same, with the ones leaving your domain called out first.

Console report, CSV and HTML output, and an exit code for a scheduled check.

## The problem

Two things hide in mailbox forwarding:

- A user sets up a forward to their personal address before leaving, or "just for
  vacation", and it stays for years. Mail keeps leaving the company and nobody knows.
- Someone with a stolen password adds an inbox rule that forwards mail out and deletes
  the original. The user sees an empty inbox, not a compromise.

Microsoft 365 records both, but in two different places: the mailbox properties and the
inbox rules. Finding them means exporting both and reading a few hundred rows.

This script joins them and prints the ones that matter, with the external destinations
first.

![Example HTML report](report-example.png)

## What it reports

| Code | Severity | Meaning |
| --- | --- | --- |
| `EXTERNAL_FORWARD` | critical | The mailbox forwards to an address outside your domains |
| `FORWARD_WITH_COPY` | critical | External forward with "keep a copy" on: the user never sees that it is happening |
| `RULE_FORWARD_EXTERNAL` | critical | An enabled inbox rule forwards, redirects or forwards-as-attachment to an external address |
| `RULE_FORWARD_INTERNAL` | warning | An enabled inbox rule forwards inside your domains |
| `INTERNAL_FORWARD` | info | The mailbox forwards to another mailbox you own |

A rule that forwards outside and also deletes the original is called out in the message,
because that is the pattern that leaves no trace in the mailbox.

Exit codes: `0` nothing forwarded, `2` warnings only, `3` at least one critical finding.

## Requirements

Windows PowerShell 5.1 or PowerShell 7, and the Exchange Online PowerShell module for the
export step (`Install-Module ExchangeOnlineManagement`). The script itself only reads two
CSV files and needs no module.

## Quick start

Export from a session that has Exchange Online access:

```powershell
Connect-ExchangeOnline -UserPrincipalName admin@contoso.com

Get-Mailbox -ResultSize Unlimited |
    Select-Object Identity, PrimarySmtpAddress, ForwardingSmtpAddress,
                  ForwardingAddress, DeliverToMailboxAndForward |
    Export-Csv C:\tools\mailboxes.csv -NoTypeInformation -Encoding UTF8

Get-Mailbox -ResultSize Unlimited | ForEach-Object {
    $address = $_.PrimarySmtpAddress
    Get-InboxRule -Mailbox $address -ErrorAction SilentlyContinue |
        Select-Object @{ n = 'Mailbox'; e = { $address } }, Name, Enabled,
                      ForwardTo, RedirectTo, ForwardAsAttachmentTo, DeleteMessage
} | Export-Csv C:\tools\rules.csv -NoTypeInformation -Encoding UTF8
```

Then audit:

```powershell
.\Invoke-MailboxForwardingAudit.ps1 -MailboxCsv C:\tools\mailboxes.csv -RuleCsv C:\tools\rules.csv -InternalDomains contoso.com
```

Add every domain you own to `-InternalDomains` (`contoso.com,contoso.onmicrosoft.com`);
anything else counts as external. Without the parameter, the domain of each mailbox's own
address is the only internal domain.

Try it with the included samples:

```powershell
.\Invoke-MailboxForwardingAudit.ps1 -MailboxCsv .\sample-mailboxes.csv -RuleCsv .\sample-rules.csv -InternalDomains contoso.com -Html .\report.html
```

## Example output

From the included samples (10 mailboxes, 6 rules, fictional accounts):

```
==============================================================================
 Mailbox forwarding audit
==============================================================================
 Source  : sample-mailboxes.csv + sample-rules.csv
 Time    : 2026-12-29 09:39
 Scope   : 10 mailbox(es), 6 inbox rule(s)

 Findings
   [CRITICAL] EXTERNAL_FORWARD  ahmed.mostafa@contoso.com
      Mailbox forwards to ahmed.personal@example.net.
   [CRITICAL] RULE_FORWARD_EXTERNAL  ahmed.mostafa@contoso.com / Send to personal
      Enabled inbox rule forward to ahmed.private@external.example.
   [CRITICAL] RULE_FORWARD_EXTERNAL  hr@contoso.com / Notify recruiter
      Enabled inbox rule forward to recruiter@partner.example.
   [CRITICAL] EXTERNAL_FORWARD  kareem.fathy@contoso.com
      Mailbox forwards to collect@external.example. A copy also stays in the mailbox, so the user never sees the forward in their inbox.
   [CRITICAL] FORWARD_WITH_COPY  kareem.fathy@contoso.com
      External forward with "keep a copy" enabled: the classic hidden exfiltration setup
   [CRITICAL] RULE_FORWARD_EXTERNAL  kareem.fathy@contoso.com / Hide and forward
      Enabled inbox rule redirect to collect@external.example. The rule also deletes the original, so nothing is left in the mailbox to notice.
   [CRITICAL] RULE_FORWARD_EXTERNAL  youssef.ibrahim@contoso.com / Vacation forward
      Enabled inbox rule forward to youssef.home@external.example.
   [WARNING] RULE_FORWARD_INTERNAL  mona.hassan@contoso.com / Finance to colleague
      Enabled inbox rule forward to sara.adel@contoso.com.
   [INFO] INTERNAL_FORWARD  sara.adel@contoso.com
      Mailbox forwarding address is archive@contoso.com

 Result: 9 finding(s); exit code 3
```

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `-MailboxCsv FILE` | required | Export of `Get-Mailbox` |
| `-RuleCsv FILE` | none | Export of `Get-InboxRule`; without it only mailbox-level forwarding is checked |
| `-InternalDomains` | mailbox domain | Domains to treat as internal |
| `-OutCsv FILE` | none | Also write the findings as a CSV |
| `-Html FILE` | none | Also write a standalone HTML report |
| `-SelfTest` | off | Run the built-in checks (18 of them) and exit |

## Putting it on a schedule

```powershell
& C:\tools\Invoke-MailboxForwardingAudit.ps1 -MailboxCsv C:\tools\mailboxes.csv -RuleCsv C:\tools\rules.csv -InternalDomains contoso.com -OutCsv C:\tools\forwarding.csv
if ($LASTEXITCODE -ne 0) {
    Send-MailMessage -SmtpServer mail.example.com -From sec@example.com -To it@example.com `
        -Subject "Mailbox forwarding: $LASTEXITCODE" -Attachments C:\tools\forwarding.csv
}
```

## How it decides

- A destination is external when its domain is not in `-InternalDomains` and not the
  mailbox's own domain. Addresses are read from `name@domain`, `Name <name@domain>` and
  the `{a@x, b@y}` form that `Get-InboxRule` exports use.
- Disabled rules are ignored: a rule that cannot fire is not a finding.
- Mailbox-level `ForwardingSmtpAddress` is always reported. It is the setting that most
  often survives a leaver, because it does not show up in Outlook's rules list.
- `DeliverToMailboxAndForward` is reported separately when it accompanies an external
  forward, because that combination is how a hidden copy is usually set up.
- Column names are matched loosely (`Identity`, `DisplayName`, `Name`; `ForwardTo`,
  `ForwardingSmtpAddress`), so a slightly different export still works.
- `-SelfTest` runs 18 checks against an embedded fixture: address parsing, external
  detection, each finding code, the disabled-rule rule, the exit codes and the HTML.

## Limitations

- It reads exports. It does not connect to Exchange Online and it changes nothing.
- Organisation-wide **transport rules** (`Get-TransportRule`) can forward mail too and are
  not in either export. Check them alongside this report if the question is "can mail
  leave at all".
- Delegate access, shared mailbox permissions and "send as" are a different audit.
- A forward to a distribution group that includes external members looks internal here,
  because only the address is visible in the export.
- The reports list real addresses. Treat the CSV and the HTML as internal documents.

## License

MIT. See `LICENSE`.
