# SSL\_Tracker

SSL Cert Tracker PHP/ MYSQL / HTML





JSelinger with AI



<img src="https://github.com/jselinger/SSL_Tracker/blob/main/Sample/screen1.png?raw=true" alt="App sample" >
<img src="https://github.com/jselinger/SSL_Tracker/blob/main/Sample/screen2.png?raw=true" alt="App sample" >
<img src="https://github.com/jselinger/SSL_Tracker/blob/main/Sample/screen3.png?raw=true" alt="App sample" >
<img src="https://github.com/jselinger/SSL_Tracker/blob/main/Sample/screen4.png?raw=true" alt="App sample" >



CERTIFICATE TRACKER - INSTALLATION

==================================



Requirements

\------------

\- PHP 8.2+

\- MySQL 8+ (or compatible MariaDB)

\- PHP extensions: pdo\_mysql, openssl, mbstring

\- Web server with HTTPS recommended

\- Outbound network access from PHP to target domains on TCP/443

\- A working local mail transport for PHP mail()



Install

\-------

1\. Create a MySQL user and database, or import schema.sql (it creates

&#x20;  certificate\_tracker if permitted).

2\. Copy config.sample.php to config.php.

3\. Edit DB credentials, base\_url, timezone, central\_mailbox, from\_email,

&#x20;  and cron\_token. Use a long random cron token.

4\. Upload the directory to a PHP-enabled web server.

5\. Browse to register.php and create the first account. The first account

&#x20;  becomes administrator. Email verification is required before sign-in.

6\. Configure the web server to deny direct access to config.php and schema.sql.

&#x20;  The included .htaccess is a starting point for Apache only.



Tenant lookup

\-------------

By default the application uses its own `SSLT\_tenants` table. Populate it with

your tenant names if running standalone.



For LAN CAT integration, edit config.php:

&#x20; tenant\_lookup.enabled = true

&#x20; tenant\_lookup.table = LC\_tenants

&#x20; tenant\_lookup.id\_column = tenant\_id

&#x20; tenant\_lookup.name\_column = tenant\_name



Confirm the actual display-name column in your LAN CAT database first.

If LAN CAT is in a different database, set tenant\_lookup.db to an array with

host, name, user, pass, charset. External tenant IDs are exposed in autocomplete;

to persist an external tenant ID in certificate rows, extend the certificates

schema with tenant\_external\_id and update certificate-edit.php accordingly.

The default build deliberately does not write into LAN CAT.



Certificate discovery

\---------------------

Domain scanning reads the certificate served by the hostname on TCP/443.

It does not enumerate every certificate installed on a server, discover

internal/private endpoints, or guarantee that every SAN resolves to the same

certificate. Scanning is performed by the PHP server, so firewall/DNS access

must permit the connection.



Upload support in this starter build accepts PEM-encoded certificate content

with .pem, .crt, or .cer extensions. PFX/P12 needs a password-protected

conversion flow and is intentionally not accepted by the initial upload form.

Private keys are not needed and should not be uploaded.



Authentication / TOTP

\---------------------

Local email/password authentication and email verification are implemented.

The login flow supports RFC 6238 TOTP. After signing in, open Authenticator

in the navigation and follow the manual setup instructions in Google

Authenticator. Confirm with a six-digit code to enable it. Recovery codes and

administrator-enforced MFA are not included in this starter build. Google

Authenticator TOTP is not Google OAuth.



SSO

\---

The config contains an SSO settings placeholder. No OIDC/SAML login is active

in this initial build. Implement an OIDC/SAML provider and map its stable

subject identifier to users before enabling SSO.



Cron

\----

Run once daily. Example:

&#x20; 15 7 \* \* \* curl -fsS "https://certs.example.com/cron.php?token=YOUR\_LONG\_TOKEN"



Or use CLI:

&#x20; php /path/to/cron.php

For CLI, pass the token as an environment/header equivalent is not provided

in this starter; easiest is to invoke the URL from cron or adapt cron.php to

read an environment variable.



Warnings are sent at 90, 60, 30, 7, and 5 days before expiration. A unique

SSLT\_notification\_log key prevents duplicate warnings for the same certificate,

threshold, and expiration date.



Security / production checklist

\-------------------------------

\- Force HTTPS and secure session cookies.

\- Protect config.php, schema.sql, and backups from web access.

\- Replace the sample cron token.

\- Configure SPF/DKIM/DMARC and a reliable SMTP relay; PHP mail() depends on

&#x20; the host's MTA.

\- Add rate limiting and password reset flows.

\- Complete TOTP enrollment, recovery codes, and administrator user controls.

\- Add upload size limits and malware scanning.

\- Add audit logging and role-based access before multi-user deployment.

\- Validate the LAN CAT tenant schema mapping before enabling external lookup.







