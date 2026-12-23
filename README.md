# GPO Master

A menu-driven PowerShell script for viewing and managing Group Policy links in Active Directory. It can create GPOs, link them, change their link order (precedence) and undo those link changes.

Every change shows a plan first, asks for confirmation, saves a rollback point and is checked on the domain controller afterward.

## Requirements

- **Windows PowerShell 5.1.** PowerShell 7 is not supported.
- **RSAT:** Group Policy Management Tools, and AD DS and AD LDS Tools.
- **Rights:** View mode only needs read access. Change mode needs Domain Admins, Enterprise Admins or delegated GPO rights.
- **Network access** to a writable domain controller, including SMB to its SYSVOL share if you create GPOs.
- **Optional:** the ImportExcel module, to get the GPO map as a single Excel workbook.

## Quick start

1. Open `GPO-Master.ps1` and set these at the top:

   ```powershell
   $Domain    = 'corp.contoso.com'          # blank = the domain you are logged on to
   $DryRun    = $true                       # practice first, nothing is changed
   $LogFolder = 'D:\Secure\GPOMaster'       # see "Move the log folder" below
   ```

2. Hold **Shift**, right-click **Windows PowerShell ISE**, choose **Run as different user** and sign in with your admin account. The Group Policy cmdlets have no credential option, so the whole ISE window has to run as that account.
3. Open the script and press **F5**.
4. Choose **[1] View** to look around, then **[2] Change** to walk through a dry run.
5. When the plan looks right, set `$DryRun = $false` and run it again.

If Windows blocks a downloaded copy, run `Unblock-File .\GPO-Master.ps1`. If your policy only allows signed scripts, sign it with your code-signing certificate.

### Move the log folder

By default everything is saved in `%TEMP%\GPOMaster`, **including the rollback points**. Windows can clear that folder, and it belongs to one account, so other admins cannot see it. For real use, set `$LogFolder` to a permanent folder that only admins can open.

## Menus

**Main menu:** `[1]` View, `[2]` Change, `[R]` Rollback, `[F]` Refresh the GPO and OU lists, `[Q]` Quit

### View (read-only)

| Key | What it shows |
| --- | --- |
| 1 | GPO links on an OU, in link order |
| 2 | Effective precedence for an OU, including inherited GPOs |
| 3 | Everywhere a GPO is linked, including AD sites |
| 4 | All GPOs with link counts, to find unlinked ones |
| 5 | Full link report, saved as CSV |
| 6 | GPO map: every GPO, its settings and its links, for Excel |
| 7 | FSMO roles: who holds each one and whether it responds |

### Change

| Key | What it does |
| --- | --- |
| 1 | Create a GPO and link it to one or more OUs |
| 2 | Link an existing GPO to one or more OUs |
| 3 | Change the link order on an OU |
| 4 | Enable, disable or enforce a link |
| 5 | Remove a link (the GPO itself is kept) |
| R | Roll back a previous change |
| V | View the links on an OU |

Link order 1 has the highest precedence and wins when settings conflict.

## Safety checks

- Nothing is applied until you type `YES`.
- Changes to the domain root, the Domain Controllers OU or the two default GPOs also need you to type the domain name.
- If the rollback point cannot be saved, the change does not run.
- Reordering and link options stop if someone else changed the OU after you viewed it.
- A ticket number can be recorded with each change. Set `$RequireChangeTicket = $true` to make it mandatory.

## Rollback

Press **[R]**, then **Enter** to pick the most recent change, or type a number from the list. The script shows the current links and what they will be restored to before you confirm. A rollback saves its own rollback point, so it can be undone too.

**Rollback restores** links on OUs and the domain root: which GPOs are linked, their order, and whether they are enabled or enforced. It can also delete a GPO that the change created, after backing it up.

**Rollback does not restore:**

- Settings inside a GPO.
- Links to a GPO that has since been deleted.
- Anything older than `$RollbackRetentionDays` (90 days by default).

If links on the OU changed again after the original change, you get a warning, because a rollback overwrites those later changes.

## Settings

All settings are at the top of the script. These matter most:

| Setting | Default | Purpose |
| --- | --- | --- |
| `$Domain` | blank | Domain to manage. Blank = the domain you are logged on to |
| `$Server` | blank | Domain controller to use. Blank = PDC Emulator |
| `$DryRun` | `$false` | Show changes without making them |
| `$UseGridView` | `$true` | Pick OUs and GPOs from a pop-up list instead of typing |
| `$RequireChangeTicket` | `$false` | Make the ticket number mandatory |
| `$LogFolder` | `%TEMP%\GPOMaster` | Logs, reports and rollback points |
| `$LogLevel` | `INFO` | `DEBUG` also records the commands that were run |
| `$LogRetentionDays` | `30` | Days to keep logs, reports and snapshots. 0 = forever |
| `$RollbackRetentionDays` | `90` | Days to keep rollback points. 0 = forever |
| `$MapFolder` | blank | Where GPO maps are saved. Blank = the Reports folder |
| `$MapIncludeSettings` | `$true` | Include every GPO setting in the map. `$false` is much faster |

You can also set default names, OUs and link options there, so you can press Enter at the prompts.

## Files it creates

```
GPOMaster/
  Logs/        Text log, JSON lines for a SIEM, change log CSV, transcripts
  Snapshots/   Link order of each OU before a change (CSV)
  Reports/     Link reports, FSMO reports and GPO maps
  Rollback/    Rollback points and GPO backups
```

These files describe your domain, and a GPO map holds your full Group Policy configuration. Keep them somewhere access-controlled and never commit them to this repository.

GPO map folders and GPO backups are **not** removed by the retention settings, so delete old ones yourself.

If a GPO contains an old Group Policy Preferences password (MS14-025), the map redacts the value and flags the GPO so you can remove it.

## Troubleshooting

| Message | What to do |
| --- | --- |
| `This script needs Windows PowerShell 5.1` | Use Windows PowerShell ISE, not PowerShell 7 |
| `Missing module` | Install the two RSAT tools listed under Requirements |
| `ConstrainedLanguage mode` | Sign the script, or run it from a path your AppLocker or WDAC policy allows |
| `you are not in Domain Admins` | Check which account ISE is running as |
| `cannot reach \\...\SYSVOL` | Fix SMB access to the domain controller before creating GPOs |
| `read-only DC` | Set `$Server` to a writable domain controller, or leave it blank |

## Limits

- Links on AD sites can be viewed but not changed.
- The script manages GPOs and their links. Edit the settings inside a GPO in Group Policy Management.
