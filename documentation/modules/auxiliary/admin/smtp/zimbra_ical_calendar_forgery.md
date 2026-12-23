## Vulnerable Application

Zimbra Collaboration processes `text/calendar` MIME parts during SMTP delivery.
Three sender-authorization failures allow an unauthenticated email sender to alter
Calendar state without the target opening the email:

* CVE-2026-93627 accepts a `CANCEL` or replacement `REQUEST` without verifying
  that the message sender owns the named organizer. It moves an attendee's
  meeting to Trash or replaces the details in that attendee's copy.
* CVE-2026-93628 accepts a `REPLY` without verifying that the message sender owns
  the named attendee. It changes that attendee's status in the organizer's copy.
* CVE-2026-93629 accepts a fresh `REQUEST` without binding the message sender to
  the named organizer. With automatic invitation insertion enabled, it creates a
  Calendar item and optional reminder under that organizer's name.

These issues remain exploitable on
[Zimbra 10.1.23](https://wiki.zimbra.com/wiki/Zimbra_Releases/10.1.23#Security_Fixes).
Testing covered 10.1.16, 10.1.21, 10.1.22, and 10.1.23; all five Calendar mutations
were independently verified on 10.1.22 and 10.1.23. The introduced release is unknown, and no
fixed release is established. The module imposes no version restriction.

SMTP acceptance is not proof of Calendar impact because filtering, policy, and
LMTP delivery occur later. Supplying the verification mailbox credentials makes
the module inspect the result with owner-authorized Zimbra SOAP. It refuses to
send if those credentials do not identify the mailbox whose state will change,
if an existing event does not match the supplied metadata, or if a phantom UID
is already present. Cancellation and RSVP checks can establish that the same
appointment moved to Trash or acquired the selected participation status, but an
owner action or legitimate reply could have produced either change independently.
The module reports these observations without creating a vulnerability record.
Phantom injection and replacement requests are reported only after their
attacker-selected meeting details appear.

`check` does not send mail. AutoCheck defaults to `false` because verification
credentials are optional. With the SOAP verifier configured, a successful
`check` returns `Detected`: it identifies Zimbra and validates the selected
action's prerequisites, but cannot establish exploitability without delivery.
Without verification credentials, SMTP reachability returns `Unknown`.

Verification sessions are logged out after `check` or the final verification
step in `run`, including early failures and cancellation after authentication.
If logout is unconfirmed, the warning identifies the account, server and session
creation time. The module instance retains the token for cleanup retry without
printing it. Restore the original web target settings before retrying cleanup;
if the instance is gone, use account or administrator controls to revoke the
session, or allow it to expire.

### Lab setup

The tested lab used Network Edition on Ubuntu 22.04 x64. To recreate it, obtain
the Ubuntu 22.04 installer from the
[Zimbra 10.1 download page](https://www.zimbra.com/product/download/zimbra-collaboration-network-edition/)
and a [10.1 trial license](https://www.zimbra.com/connect/forms/?form=trial-license).
Follow the [single-server installation guide](https://zimbra.github.io/documentation/zimbra-10/single-server-install.html),
including its hostname, DNS, licensing, and account-provisioning requirements.
Then apply the 10.1.22 cumulative patch using the
[vendor's patch instructions](https://wiki.zimbra.com/wiki/Zimbra_Releases/10.1.0/patch_installation).
The download provides the base installer; select the 10.1.22 patch packages to
reproduce the tested release.
Check the installed release and services on the server:

```bash
sudo -iu zimbra zmcontrol -v
sudo -iu zimbra zmcontrol status
```

For the 10.1.22 test, the host reported `10.1.22.GA.4655.UBUNTU22_64 NETWORK`
while the mailbox SOAP component reported `10.1.21`. The module's `check`
message uses the SOAP component version. Record `zmcontrol -v` as well when
testing a patched installation.

SOAP verification uses the standard Metasploit HTTP client. Set `VHOST` to the
Zimbra hostname when connecting by IP; a private or self-signed certificate does
not prevent the test. Use `WEB_SSL true` to encrypt mailbox credentials in transit.

Create two ordinary accounts, an organizer and an attendee, using the installed
mail domain. Confirm that an email from a separate external sender reaches the
attendee. For `PHANTOM_INJECT`, ensure the attendee has automatic invitation
insertion enabled. For example, substituting the lab's actual attendee address:

```bash
sudo -iu zimbra zmprov ma attendee@lab.example zimbraPrefCalendarAutoAddInvites TRUE
```

For `CANCEL_MODIFY` and `RSVP_FORGE`, create a dedicated, non-recurring meeting
in the organizer's webmail Calendar and invite the attendee. Confirm the event
exists in both mailboxes. Export the affected mailbox's Calendar through the
webmail Import/Export preferences, or use the server's
[Calendar REST export](https://wiki.zimbra.com/wiki/Zimbra_REST_API_Reference%3AGet_Calendar):

```bash
sudo -iu zimbra zmmailbox -z -m attendee@lab.example getRestURL '/Calendar?fmt=ics' > attendee-calendar.ics
sudo -iu zimbra zmmailbox -z -m organizer@lab.example getRestURL '/Calendar?fmt=ics' > organizer-calendar.ics
```

Use the attendee's export for `CANCEL_MODIFY` and the organizer's export for
`RSVP_FORGE`. Find that meeting's `VEVENT` by its unique `SUMMARY`. Record its `UID`,
`ORGANIZER`, `ATTENDEE`, `SEQUENCE`, `DTSTART`, and `DTEND`; an omitted
`SEQUENCE` means zero. Use the email addresses without the `mailto:` prefix,
and convert any `TZID`-qualified meeting times to UTC before setting the module's
timestamp options.
Use a fresh meeting for cancellation, or test replacement before cancellation,
because cancellation moves the attendee's copy to Trash. Re-export the attendee's
Calendar after a replacement to obtain that copy's current sequence. For RSVP testing, select a
participation status different from the attendee's current status in the
organizer's copy.

## Verification Steps

Use exactly one Zimbra server or SMTP relay. Both `RHOSTS` and its `RHOST` alias
work, including as arguments to `run`. Multiple destinations are rejected before
delivery or SOAP authentication.

### Phantom meeting injection

1. Prepare the lab and accounts described above, then start Metasploit Framework
   from the source checkout.
2. Run: `use auxiliary/admin/smtp/zimbra_ical_calendar_forgery`
3. Run: `set RHOSTS <smtp-host>`
4. Run: `set ACTION PHANTOM_INJECT`
5. Run: `set MAILFROM <external-sender>`
6. Run: `set MAILTO <recipient>`
7. Run: `set ORGANIZER <claimed-organizer>`
8. Set `VERIFY_USERNAME` and `VERIFY_PASSWORD` to the recipient mailbox
   credentials. Set `VHOST` to the Zimbra hostname if `RHOST` is an IP address.
9. Run `check`; expect `Detected` after the SMTP and SOAP prerequisites pass.
10. Run `run`; expect `Verified forged event ...` after the new item appears in
    the recipient's Calendar with the selected organizer, details, and reminder.

### Existing-event cancellation or modification

1. Start Metasploit Framework from the source checkout.
2. Run: `use auxiliary/admin/smtp/zimbra_ical_calendar_forgery`
3. Run: `set RHOSTS <smtp-host>`
4. Run: `set ACTION CANCEL_MODIFY`
5. Run: `set MAILFROM <external-sender>`
6. Run: `set MAILTO <attendee-copy-owner>`
7. Set `ORGANIZER`, `UID`, `SEQUENCE`, `START_TIME`, and `END_TIME` from the
   existing event. The timestamps must use the UTC format documented below.
8. Leave `ICAL_METHOD` as `CANCEL`, or select `REQUEST` and set the replacement
   `SUBJECT`, `START_TIME`, `END_TIME`, `LOCATION`, and `DESCRIPTION`.
9. Set `VERIFY_USERNAME` and `VERIFY_PASSWORD` to the account in `MAILTO`.
   Set `VHOST` to the Zimbra hostname if needed.
10. Run `check`; expect `Detected` after the existing event is matched.
11. Run `run`; expect an observation that the same item moved to Trash for
    `CANCEL`, or verification of the selected meeting details for `REQUEST`.
    The cancellation observation alone does not establish what caused the move.

### RSVP status forgery

1. Start Metasploit Framework from the source checkout.
2. Run: `use auxiliary/admin/smtp/zimbra_ical_calendar_forgery`
3. Run: `set RHOSTS <smtp-host>`
4. Run: `set ACTION RSVP_FORGE`
5. Run: `set MAILFROM <external-sender>`
6. Run: `set MAILTO <organizer-copy-owner>`
7. Set `ORGANIZER`, `UID`, `SEQUENCE`, `ATTENDEE`, `START_TIME`, and `END_TIME`
   from the existing event. Use UTC timestamps.
8. Set `PARTSTAT` to a status different from the current organizer-copy value.
9. Set `VERIFY_USERNAME` and `VERIFY_PASSWORD` to the organizer mailbox
   credentials. Its primary address must match both `MAILTO` and `ORGANIZER`.
   Set `VHOST` to the Zimbra hostname if needed.
10. Run `check`; expect `Detected` after the event and attendee are matched.
11. Run `run`; expect an observation of the selected participation status in
    the organizer's event. This observation alone cannot distinguish the forged
    reply from a legitimate reply and does not create a vulnerability record.

In every action, `MAILFROM` is deliberately distinct from the calendar identity
that it claims, and is used as both the RFC sender and SMTP envelope sender.
The verification credentials are optional during normal use. If omitted, the
module confirms only SMTP acceptance and does not create a vulnerability record.

If the final SMTP acknowledgement is missing or the connection is interrupted,
delivery is unconfirmed. The message or Calendar change may already exist.
Establish that SMTP and downstream delivery have settled, then inspect the
affected mailbox, mail logs, and printed UID before retrying. An empty mailbox
while delivery is still pending does not establish that the message was rejected.
Include any resulting event or message in cleanup.

### Cleanup

The module leaves delivered mail and Calendar changes in place. Record the
UID printed for each run. In the dedicated test mailboxes, remove the matching
meetings and invitation/reply messages, including the canceled item in Trash.
Confirm those exact UIDs are absent from the affected calendars. Restore any
account preference changed for the test and remove the local Calendar exports.

## Options

### MAILFROM

Untrusted sender used in both the message `From` field and SMTP envelope.
There is no default; set an address accepted by the target SMTP service.
`PHANTOM_INJECT` and `CANCEL_MODIFY` require it to differ from `ORGANIZER`;
`RSVP_FORGE` requires it to differ from `ATTENDEE`.

### MAILTO

SMTP recipient whose Zimbra instance processes the component. This is the
affected attendee-copy owner for `PHANTOM_INJECT` and `CANCEL_MODIFY`, and the
affected organizer-copy owner for `RSVP_FORGE`.

### USERNAME, PASSWORD, SmtpCAFile, and SSLServerNameIndication

The inherited `USERNAME` and `PASSWORD` configure SMTP AUTH. Authentication
requires STARTTLS or implicit TLS with a trusted relay certificate and matching
hostname. For a private CA, set `SmtpCAFile` to its PEM certificate file. When
`RHOST` is an IP address, set `SSLServerNameIndication` to the relay's certificate
hostname. Credential-free delivery remains available when the relay permits it.

### ORGANIZER

Organizer address claimed in the iCalendar component.

### SUBJECT

Meeting title used in the email and Calendar item. The default is
`Calendar update`. Set a unique title when preparing test events or checking cleanup.
`SUBJECT`, `LOCATION`, and `DESCRIPTION` accept single-line UTF-8 text.

### UID

Existing event UID required by `CANCEL_MODIFY` and `RSVP_FORGE`. For
`PHANTOM_INJECT`, an empty value generates a new UID. When verification is
enabled, a supplied phantom UID must not already exist. Supplied UIDs cannot
have leading or trailing whitespace.

### ATTENDEE

Existing attendee whose status `RSVP_FORGE` changes.

### PARTSTAT

Attacker-selected `RSVP_FORGE` participation status. Supported values are
`ACCEPTED`, `DECLINED`, `TENTATIVE`, and `NEEDS-ACTION`.

### ICAL_METHOD

`CANCEL_MODIFY` operation. `CANCEL` moves the attendee's entire matching event
or recurring series to Trash. `REQUEST` replaces that attendee copy's subject,
times, location, and description. `REQUEST` requires verification credentials
and refuses recurring meetings because the generated replacement cannot preserve
their schedule. Verification also refuses existing events whose calendar or any
parent folder is in Trash, or whose folder ancestry cannot be read.

### SEQUENCE

iCalendar sequence at least as high as the stored event sequence. The default
is 1; valid values are 0 through 2,147,483,647. A stale sequence can be ignored.
Verification reads and checks the stored value before delivery. A new
`PHANTOM_INJECT` event always uses sequence 0.

### START_TIME and END_TIME

UTC timestamps in `YYYYMMDDTHHMMSSZ` format. Supply both or neither. Empty
values generate a one-hour meeting starting two hours after module execution.
They are included in every calendar message. For cancellation and RSVP messages,
use the original meeting times when known.

### LOCATION and DESCRIPTION

Attacker-selected text for phantom and replacement requests. Empty values are
still included and can overwrite fields during `CANCEL_MODIFY` `REQUEST`.

### REMINDER_MINUTES

Lead time for a phantom meeting's display alarm. The default is 5 minutes;
valid values are 0 through 2,147,483,647, matching Zimbra's integer duration field. Zero omits the alarm.

### WEB_PORT, WEB_SSL, TARGETURI, and VHOST

HTTP settings used by optional SOAP verification. `WEB_PORT` defaults to 443, `WEB_SSL` to true, and `TARGETURI` to `/`.
SOAP uses the standard Framework HTTP client and TLS behavior. Set `VHOST` to
the Zimbra hostname when connecting by IP. This selects SOAP SNI independently
of the SMTP relay's `SSLServerNameIndication`. Setting `WEB_SSL false` selects
plaintext HTTP. SMTP uses `RPORT` and its inherited connection options. The
former `WebCAFile` option is no longer needed.

### VERIFY_USERNAME and VERIFY_PASSWORD

Credentials used to verify Calendar state. Supply both or neither; both are
required for `CANCEL_MODIFY` with `ICAL_METHOD REQUEST`. The
account must match `MAILTO` for every action and also `ORGANIZER` for
`RSVP_FORGE`. Use the mailbox's primary
address for that identity; verification compares the authenticated account's
canonical name. These credentials are separate from the
inherited `USERNAME` and `PASSWORD` options, which configure SMTP AUTH.

When authentication succeeds and a Metasploit database is active, Framework
stores the validated username, password, and successful login. This can happen
during `check` or before a later mailbox-identity or Calendar-prerequisite
check refuses the action.

The SOAP verifier suppresses raw `HttpTrace` request and response output,
including headers-only tracing, because those exchanges contain mailbox
passwords, authentication tokens, and routing cookies. This does not change the
configured trace settings or Framework's credential database reporting.

### VERIFY_TIMEOUT

Seconds to poll for the Calendar change. The default is 30; valid values are 1 through 120.
An HTTP request already in progress can extend the wait; `HttpClientTimeout` controls that request.

## Actions

### PHANTOM_INJECT

Delivers a fresh `REQUEST` under the claimed organizer. Optional SOAP
verification checks automatic insertion, UID freshness, the created item's
organizer, details, dates, requested reminder, and non-Trash folder.

### RSVP_FORGE

Delivers a `REPLY` under the claimed attendee. Optional SOAP verification checks
that the attendee existed before delivery and received exactly the selected
participation status afterward. It reports that state as an observation because
a legitimate attendee reply can produce the same transition.

### CANCEL_MODIFY

Delivers a `CANCEL` or replacement `REQUEST`. SOAP verification is required for
replacement and optional for cancellation. It checks the original event ownership,
organizer, sequence, folder ancestry, and resulting Trash or attacker-selected
state. Replacement also requires a non-recurring event. A move to Trash is reported as an observation because
the SOAP state alone cannot attribute it to the delivered cancellation.

## Scenarios

### ZCS 10.1.16 Network Edition on Ubuntu 22.04 x64 - PHANTOM_INJECT

The following December 1, 2026 capture came from the licensed ZCS
`10.1.16.GA.4655.UBUNTU22_64 NETWORK` lab before the later message-generation
changes. Account credentials and network addresses are redacted. It used an
operator-selected UID and explicitly enabled AutoCheck. The December 3 module
revision was separately tested on 10.1.16 with all five mutations and cleanup;
the 10.1.22 results were captured on December 2 using the earlier revision.

An external SMTP sender claimed a different local organizer. The recipient
credential was used only for Calendar read-back.

```text
msf auxiliary(admin/smtp/zimbra_ical_calendar_forgery) > check

[*] <target-host>:25 - The service is running, but could not be validated. Zimbra SOAP verified the action prerequisites for <victim> on 10.1.16; controlled SMTP delivery is required to test exploitability
msf auxiliary(admin/smtp/zimbra_ical_calendar_forgery) > run

[*] <target-host>:25 - Running automatic check ("set AutoCheck false" to disable)
[!] <target-host>:25 - The service is running, but could not be validated. Zimbra SOAP verified the action prerequisites for <victim> on 10.1.16; controlled SMTP delivery is required to test exploitability
[*] <target-host>:25 - Delivering forged REQUEST for UID MSF-ICAL-20261201T173030Z-e95aacd2@lab.local to <victim>
[*] <target-host>:25 - RFC and envelope sender: <external-sender>
[*] <target-host>:25 - Claimed organizer: <attacker>
[*] <target-host>:25 - Starting tls
[*] <target-host>:25 - SMTP accepted the forged REQUEST message (250 2.0.0 Ok: queued as D6BE1168DA3)
[+] <target-host>:25 - Verified forged event MSF-ICAL-20261201T173030Z-e95aacd2@lab.local under organizer <attacker>
[*] Auxiliary module execution completed
```

Independent cleanup removed the exact event UID and its test messages. Searches
for that UID and the unique subject were empty afterward.
