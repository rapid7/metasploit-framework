## Vulnerable Application

The Contest Gallery WordPress plugin contains an unauthenticated SQL injection in
its `post_cg1l_resend_unconfirmed_mail_frontend` AJAX action. The vulnerable
`cgl_mail` parameter reaches a SQL query through `sanitize_email()` without
`$wpdb->prepare()`.

Affected plugin releases are 28.1.4 and earlier. Release 28.1.5 contains the fix.
A vulnerable release archive can be obtained from the WordPress plugin repository:

* https://downloads.wordpress.org/plugin/contest-gallery.28.1.4.zip

Install and activate the plugin through the WordPress administration interface.
This module requires no valid WordPress account.

## Verification Steps

1. Install WordPress and the Contest Gallery plugin version 28.1.4 or earlier.
1. Start `msfconsole`.
1. Do: `use auxiliary/scanner/http/wp_contest_gallery_sqli`
1. Do: `set rhosts [ip]`
1. Do: `run`
1. If the publicly accessible plugin readme reports a version before 28.1.5, you should
   receive an `Appears` check result identifying the detected plugin version.
1. A plugin reporting 28.1.5 or later should be reported as safe.

## Options

No module-specific options.

## Scenarios

No live WordPress lab scenario is included. The module has been syntax-checked,
RuboCop-checked, and editor-diagnostic-checked, but SQL-injection behavior and
readme detection have not been run against a live target in this environment.
