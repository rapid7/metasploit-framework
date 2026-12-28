## Vulnerable Application

The Contest Gallery WordPress plugin contains an unauthenticated SQL injection in
its `post_cg1l_resend_unconfirmed_mail_frontend` AJAX action. The vulnerable
`cgl_mail` parameter reaches a SQL query through `sanitize_email()` without
`$wpdb->prepare()`.

Affected plugin releases are 28.1.4 and earlier. Release 28.1.5 contains the fix.
A vulnerable release archive can be obtained from the WordPress plugin repository:

* https://downloads.wordpress.org/plugin/contest-gallery.28.1.4.zip

### Lab Setup

The following commands create a local WordPress and MariaDB lab on
`http://127.0.0.1:8080` with the vulnerable plugin:

```sh
docker network create wpcontest-lab
docker run -d --name wpcontest-db --network wpcontest-lab \
  -e MARIADB_ROOT_PASSWORD=rootpass \
  -e MARIADB_DATABASE=wordpress \
  -e MARIADB_USER=wp \
  -e MARIADB_PASSWORD=wppass \
  mariadb:10.11
docker run -d --name wpcontest-web --network wpcontest-lab -p 127.0.0.1:8080:80 \
  -e WORDPRESS_DB_HOST=wpcontest-db:3306 \
  -e WORDPRESS_DB_USER=wp \
  -e WORDPRESS_DB_PASSWORD=wppass \
  -e WORDPRESS_DB_NAME=wordpress \
  wordpress:php8.2-apache
```

After the containers are ready, install WordPress, install and activate Contest
Gallery 28.1.4, create a page containing the `[cg_users_login]` shortcode, and
seed a user entry:

```sh
docker run --rm --network wpcontest-lab --volumes-from wpcontest-web \
  -e WORDPRESS_DB_HOST=wpcontest-db:3306 \
  -e WORDPRESS_DB_USER=wp \
  -e WORDPRESS_DB_PASSWORD=wppass \
  -e WORDPRESS_DB_NAME=wordpress \
  wordpress:cli core install --url=http://localhost:8080 \
  --title="Contest Gallery Lab" --admin_user=admin \
  --admin_password="$(openssl rand -hex 12)" --admin_email=admin@example.com --skip-email

docker run --rm --network wpcontest-lab --volumes-from wpcontest-web \
  -e WORDPRESS_DB_HOST=wpcontest-db:3306 \
  -e WORDPRESS_DB_USER=wp \
  -e WORDPRESS_DB_PASSWORD=wppass \
  -e WORDPRESS_DB_NAME=wordpress \
  wordpress:cli plugin install contest-gallery --version=28.1.4 --activate

docker run --rm --network wpcontest-lab --volumes-from wpcontest-web \
  -e WORDPRESS_DB_HOST=wpcontest-db:3306 \
  -e WORDPRESS_DB_USER=wp \
  -e WORDPRESS_DB_PASSWORD=wppass \
  -e WORDPRESS_DB_NAME=wordpress \
  wordpress:cli post create --post_type=page --post_status=publish \
  --post_title="Login" --post_content="[cg_users_login]" --porcelain

docker run --rm --network wpcontest-lab --volumes-from wpcontest-web \
  -e WORDPRESS_DB_HOST=wpcontest-db:3306 \
  -e WORDPRESS_DB_USER=wp \
  -e WORDPRESS_DB_PASSWORD=wppass \
  -e WORDPRESS_DB_NAME=wordpress \
  wordpress:cli db query "INSERT INTO wp_contest_gal1ery_create_user_entries \
  (Field_Type, Field_Content, activation_key, Version) VALUES \
  ('main-mail', 'dummy@example.com', 'dummykey', '28.1.4');"
```

The `[cg_users_login]` page exposes the `cg1l_action` nonce the module needs,
and the seeded entry ensures the vulnerable subquery is evaluated.

## Verification Steps

1. Install WordPress and the Contest Gallery plugin version 28.1.4 or earlier.
1. Start `msfconsole`.
1. Do: `use auxiliary/scanner/http/wp_contest_gallery_sqli`
1. Do: `set rhosts [ip]`
1. Do: `set rport [port]`
1. Do: `check`
1. If the publicly accessible plugin readme reports a version before 28.1.5, you should
   receive an `Appears` check result identifying the detected plugin version.
1. Do: `run`
1. The module should retrieve a Contest Gallery nonce, confirm the time-based blind
   SQL injection, and report the vulnerability.
1. A plugin reporting 28.1.5 or later should be reported as safe.

## Options

### PAGE_ID_MIN

Minimum WordPress page ID to probe for a Contest Gallery nonce when REST-based
page discovery does not find one. Defaults to `1`.

### PAGE_ID_MAX

Maximum WordPress page ID to probe for a Contest Gallery nonce when REST-based
page discovery does not find one. Defaults to `50`.

## Scenarios

### Contest Gallery 28.1.4 on WordPress with seeded user entry

```text
msf6 > use auxiliary/scanner/http/wp_contest_gallery_sqli
msf6 auxiliary(scanner/http/wp_contest_gallery_sqli) > set RHOSTS 127.0.0.1
RHOSTS => 127.0.0.1
msf6 auxiliary(scanner/http/wp_contest_gallery_sqli) > set RPORT 8080
RPORT => 8080
msf6 auxiliary(scanner/http/wp_contest_gallery_sqli) > set SSL false
SSL => false
msf6 auxiliary(scanner/http/wp_contest_gallery_sqli) > set SqliDelay 1.0
SqliDelay => 1.0
msf6 auxiliary(scanner/http/wp_contest_gallery_sqli) > set VERBOSE true
VERBOSE => true
msf6 auxiliary(scanner/http/wp_contest_gallery_sqli) > check
[*] Checking /wp-content/plugins/contest-gallery/readme.txt
[*] Found version 28.1.4 in the plugin
[+] 127.0.0.1:8080 - The target appears to be vulnerable. Contest Gallery 28.1.4 is in the vulnerable range (before 28.1.5)
msf6 auxiliary(scanner/http/wp_contest_gallery_sqli) > run
[*] Checking /wp-content/plugins/contest-gallery/readme.txt
[*] Found version 28.1.4 in the plugin
[+] The target appears to be vulnerable. Contest Gallery 28.1.4 is in the vulnerable range (before 28.1.5)
[*] Retrieved Contest Gallery nonce from page 6
[+] Contest Gallery SQL injection confirmed via time-based blind payload
[*] Scanned 1 of 1 hosts (100% complete)
[*] Auxiliary module execution completed
```
