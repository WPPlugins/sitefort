=== SiteFort Security – Firewall, Malware Scanner & Hardening ===
Contributors: securewpteam
Tags: security, malware scanner, firewall, 2fa, vulnerability
Requires at least: 6.0
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 2.1.7
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Free WordPress security with dynamic bot detection, network threat intelligence, cloud-assisted malware scans, login security and exploit protection.

== Description ==

SiteFort is a free WordPress security plugin with a layered firewall that combines dynamic bot detection, exploit protection, rate limiting, and shared threat intelligence to block malicious requests and abusive traffic. Supported firewall rules can also sync with Cloudflare to stop repeat offenders before they reach your server.

SiteFort strengthens WordPress security with site hardening, login protection, and two-factor authentication (2FA). Its malware and security scanner checks for malware, vulnerabilities, hidden administrator accounts, and other security risks, offloading resource-intensive file analysis to the cloud to reduce server load and help scans complete reliably, even on resource-limited hosting.

https://www.youtube.com/watch?v=PmzD6Lg7qL8

**[Try the Live Demo](https://demo.securewp.net/)** | [Features](https://securewp.net/wordpress-security-plugin/) | [Try Online Scanner](https://securewp.net/security-checker/)

### Core WordPress Security Features

* **Firewall & Bot Protection:** Blocks known exploit attempts, malicious scanners, abusive bots, and repeat offenders. Includes network threat intelligence, rate limiting, configurable firewall rules, and optional Cloudflare edge protection.
* **Cloud-Assisted Malware Scanner:** Detects backdoors, web shells, injected code, malicious redirects, SEO spam, and suspicious file changes, with deep threat analysis in the cloud to reduce server load.
* **Login Security & 2FA:** Protects WordPress login, WooCommerce customer accounts, and membership account access with two-factor authentication, CAPTCHA, brute-force lockouts, a custom login URL, breached-password checks, and password policies.
* **WordPress Security Hardening:** Reduces common exposure through XML-RPC, user enumeration, sensitive files, direct PHP execution, REST access, security headers, and other WordPress security controls.
* **Vulnerability Scanner:** Checks WordPress core, plugins, and themes for known vulnerabilities, affected versions, severity, CVE references where available, and remediation guidance.
* **Compromise & Reputation Checks:** Detects suspicious administrator accounts, injected content, unsafe URLs, exposed sensitive files, malicious redirects, and domain or server reputation issues.

### WordPress Firewall

SiteFort filters malicious requests, exploit attempts, and abusive traffic using layered firewall protection, bot detection, network threat intelligence, rate limiting, and configurable firewall rules.

* **Exploit Protection:** Blocks attacks targeting selected known vulnerabilities in WordPress, plugins, and themes, along with common malicious exploit payloads.
* **Malicious Scan Protection:** Blocks hacking tools and automated probes searching for vulnerable software, exposed configuration files, backups, and other sensitive resources.
* **Repeat Offender Blocking:** Automatically blocks IP addresses after repeated threat detections within a configurable time window.
* **Network Threat Protection:** Blocks known malicious IP addresses using regularly updated threat intelligence shared across the SiteFort network.
* **Bot & Crawler Controls:** Provides Basic, Balanced, and Maximum filtering presets, with separate controls for AI training crawlers.
* **Rate Limiting:** Limits excessive requests and repeated 404 activity to reduce abusive traffic.
* **Custom Firewall Rules:** Block or allow IP addresses, CIDR ranges, countries, and selected user agents, including country allow-only rules.
* **Cloudflare Protection:** Synchronizes supported firewall rules and blocks repeat attackers at Cloudflare's edge when enabled.
* **Firewall Traffic Log:** Review blocked requests, detected threats, matched rules, and firewall activity, with controls for managing IP restrictions.

### Bot Protection Policy

SiteFort provides three bot protection presets for straightforward setup, with the option to allow or block specific bots and crawlers individually.

* **Basic:** Filters automated scripts and requests without a user agent.
* **Balanced:** Adds data scraping bot protection. Recommended for most WordPress sites.
* **Maximum:** Extends filtering to unrecognized bots for websites requiring stricter automated traffic controls.
* **AI Training Crawlers:** Optionally block training-focused crawlers such as GPTBot, ClaudeBot, CCBot, and Bytespider while supported AI assistants and AI search crawlers remain allowed.

Supported search crawlers are verified using reverse DNS and published IP ranges and are allowed through bot protection, while bots impersonating known search engines are detected and blocked.

### Malware & Security Scanner

SiteFort combines hash-first file verification with cloud-assisted deep threat analysis to detect malware while reducing scan workload on the WordPress server.

* **Hash-First File Verification:** Known WordPress core, plugin, and theme files are verified against trusted hashes.
* **Deep Threat Analysis:** Files that cannot be verified by hash or show suspicious indicators are sent to the SiteFort cloud for deep threat analysis, including backdoors, web shells, injected PHP or JavaScript, malicious redirects, SEO spam, and obfuscated code.
* **File Integrity:** Detects modified WordPress core, plugin, and theme files, along with unexpected files that do not belong in trusted packages.
* **Account & Content Checks:** Checks administrator accounts, WordPress content, options, URLs, and redirects for suspicious changes and indicators of compromise.
* **Sensitive File Exposure:** Identifies publicly accessible backups, logs, configuration files, debug files, and other sensitive files commonly targeted by attackers.
* **Domain & IP Reputation:** Checks the site domain and server IP against supported blocklists and abuse intelligence.

Database and content checks run locally. External link reputation checks use hashed data rather than uploading plaintext URLs or database content.

### Login Security & 2FA

SiteFort protects WordPress login and account access against brute-force attacks, credential abuse, and unauthorized access.

* **Brute-Force & CAPTCHA Protection:** Limits repeated login attempts and adds CAPTCHA protection to WordPress, WooCommerce, and supported custom login and registration forms.
* **Two-Factor Authentication:** Adds role-based 2FA with authenticator apps, email codes, recovery codes, grace periods, and trusted devices.
* **WooCommerce & Membership 2FA:** Lets customers and members manage 2FA from WooCommerce My Account or supported custom account pages.
* **Custom Login URL:** Move the WordPress login page to a private URL and control requests to the default `wp-login.php` address.
* **Password Security:** Detects weak and breached passwords, enforces password strength, prevents reuse, and supports optional expiration policies.

### WordPress Security Hardening

SiteFort provides simple, toggle-based WordPress hardening controls to reduce common security exposure and shrink the attack surface.

* **Sensitive File Protection:** Blocks public access to WordPress configuration backups, database dumps, debug logs, backup files, installer files, and other sensitive resources, including exposed `.env` or `.git` data when present.
* **PHP Execution Protection:** Blocks PHP execution in uploads and restricts direct access to PHP files in plugin and theme directories.
* **XML-RPC Controls:** Disable XML-RPC, restrict authentication, or block pingback abuse.
* **User Enumeration Blocking:** Reduces username exposure through author archives, REST endpoints, and common discovery paths.
* **REST & Application Password Controls:** Restricts REST API access and controls WordPress Application Passwords based on site requirements.
* **File Editor Protection:** Disables the built-in WordPress theme and plugin file editor.
* **Directory Browsing Protection:** Disables directory listing to reduce file discovery and unintended information exposure.
* **Security Headers:** Analyze and manage CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, and disclosure headers.
* **Version & Metadata Cleanup:** Reduces exposed WordPress version, generator, and header information.
* **Protection Verification:** Confirms supported hardening protections are active and identifies items that require manual hosting or server configuration.

### Vulnerability Scanner

SiteFort checks installed WordPress core, plugins, and themes against vulnerability intelligence and identifies affected versions, severity, and available remediation.

* **Affected Components:** Identifies vulnerable WordPress core, plugins, and themes with installed versions, severity, and CVE references where available.
* **Fix Guidance:** Shows fixed versions and recommended actions when remediation information is available.

### Malware Repair & Quarantine

* **Delete or Quarantine (Free):** Remove malicious or unwanted files from scan results, with optional quarantine for recovery when needed.
* **One-Click Repair (Pro):** Repairs malicious or modified files directly from scan results when a trusted clean source is available.
* **Clean-File Restore (Pro):** Restores supported WordPress core, plugin, and theme files, including selected commercial plugins and themes when verified clean sources are available.

*For active WordPress compromises requiring hands-on investigation, [Securewp expert cleanup](https://securewp.net/wordpress-malware-removal/) is available for malware removal, root-cause remediation, blocklist assistance, and post-cleanup review.*

### WordPress Security Audit Log

SiteFort records important security and administrative activity, providing a clear history for review and investigation.

* **Login Activity:** Successful and failed logins, lockouts, 2FA events, and account-related activity.
* **User Changes:** User creation, updates, role changes, and other account actions.
* **Plugin & Theme Activity:** Installations, activations, deactivations, updates, and other recorded changes.
* **Security & Settings Changes:** Hardening, login security, firewall configuration, and other sensitive administrative changes.

### SiteFort Console

SiteFort Console provides a central panel for managing security across multiple WordPress sites. No separate add-on is required; Console connectivity can be enabled or disabled directly from the SiteFort plugin.

* Run security scans and review findings across sites.
* Monitor vulnerabilities and update hardening settings remotely.
* Review security status, scan history, uptime, and SSL expiry.
* Route alerts and download reports for individual sites or clients.
* Manage team access and support workflows from one place.

All site-level security features remain available directly in WordPress; Console adds centralized management for multiple sites.

### Hosting Compatibility

SiteFort supports shared hosting, managed WordPress hosting, VPS, and dedicated servers across Apache, Nginx, and LiteSpeed.

* **Cloudflare:** Works with Cloudflare-proxied sites and supports optional firewall rule sync for edge enforcement.
* **Lower-Resource Hosting:** Hash-first file verification and cloud-assisted deep analysis reduce scan workload on the hosting server.
* **Flexible Server Support:** Does not require a specific web server stack or managed hosting environment.

### Free vs Pro

**SiteFort Free** includes security hardening, firewall and bot protection, network threat protection, login security and 2FA, vulnerability scanning, activity logging, and 10,000 monthly cloud file-analysis credits. Pro removes the cloud analysis limit and adds automation, repair, monitoring, alerts, and reporting. Exploit Protection is available in both Free and Pro. New protection rules are delivered immediately to Pro users and become available to Free users after 30 days.

**SiteFort Pro adds:**

* Unlimited deep threat analysis
* Scheduled malware scans and automated vulnerability alerts
* One-click malware repair and clean-file restore
* Uptime and SSL expiry monitoring
* Slack, Discord, email, and webhook alerts
* Remote scan history and detailed security reports
* White-label options for agencies

**Managed** adds hands-on monitoring, incident response workflows, and expert cleanup coverage from the Securewp team.

See the [WordPress Security Plugin Comparison](https://securewp.net/wordpress-security-plugin-comparison/) for a feature-by-feature comparison with other WordPress security plugins.

== Installation ==

1. Install and activate SiteFort from **Plugins > Add New**, or upload the plugin ZIP file.
2. Open **SiteFort** in wp-admin and complete the setup wizard.
3. Optional: activate a free SiteFort account to enable cloud-assisted scanning, vulnerability checks, and network threat protection.
4. Review the recommended hardening, firewall, bot protection, login security, and 2FA settings.
5. Run the first security scan and review the findings.
6. Optional: configure Cloudflare protection under **SiteFort > Firewall > Protection** to extend supported firewall rules and repeat-offender blocking to the edge.

For manual installation, upload the extracted `sitefort` folder to `/wp-content/plugins/` and activate SiteFort from the **Plugins** screen.

*SiteFort requires outbound HTTPS for license activation, cloud-assisted scanning, threat intelligence updates, and optional Console sync.*

== Frequently Asked Questions ==

= Can I try SiteFort before installing it? =
Yes. A disposable WordPress demo with SiteFort preinstalled is available at https://demo.securewp.net/. No signup or installation is required, and the demo resets when the session ends.

= How does SiteFort work on WordPress multisite? =
Network-activate SiteFort and manage it from Network Admin. The installation shares one security policy, cloud connection, file scanner, IP-ban store and account 2FA enrollment. Subsites inherit protection automatically; they do not need separate manual activation. Existing plan limits and shared scan credits still apply.

Database-content checks traverse active sites in resumable batches and keep each finding tied to its source site. Site administrators cannot change the shared policy; account owners can still manage their personal 2FA. Cloudflare synchronization applies to its configured zone, which may not include every mapped domain.

For multiple WordPress networks sharing one installation, activate the primary network first and deactivate it last. Shared early-firewall and server rules affect the shared installation. Fresh multisite setup is supported; automatic consolidation of old per-site connections and conversion of an already connected standalone site require a separate reviewed workflow.

= Does SiteFort support WooCommerce, membership sites, and custom login pages? =
Yes. When SiteFort 2FA and WooCommerce are enabled, customers can manage two-factor authentication from My Account → Account security. SiteFort can also add 2FA management to membership sites, LMS dashboards, client portals, and other custom account pages. CAPTCHA protection supports WooCommerce login and registration and can also be added to supported custom login and registration forms. See the [SiteFort hardening documentation](https://securewp.net/docs/hardening/) for custom integration details.

= How does the SiteFort malware scanner work? =
SiteFort verifies known files by hash and sends only unknown or suspicious files for deeper cloud analysis. This reduces scan workload on the hosting server while still providing deep threat analysis for files that require it. Database and content checks remain on the protected site.

= Does SiteFort send WordPress database content to the cloud? =
No. Database and content checks run on the protected site. File hashes are sent first, and only files that cannot be verified by hash may be uploaded for deeper analysis. If `wp-config.php` requires analysis, sensitive configuration values are removed before upload.

= Will SiteFort bot protection affect Google or other search engines? =
SiteFort can verify supported search crawlers using reverse DNS and published IP information where available. This helps distinguish legitimate crawlers from requests impersonating known search engines.

= Does SiteFort support Cloudflare? =
Yes. SiteFort supports Cloudflare-proxied WordPress sites and can synchronize supported IP, country, and user-agent firewall rules using a scoped API token.

= Does SiteFort support country blocking? =
Yes. Country rules support both block-selected and allow-only modes. Country detection can use Cloudflare country information on proxied sites or a locally installed MaxMind GeoLite2 database.

= Does SiteFort virtually patch vulnerable plugins or themes? =
Yes, for selected known vulnerabilities. SiteFort's Exploit Protection can block supported exploitation attempts without modifying the vulnerable software. Coverage is not comprehensive, so affected plugins and themes should still be updated, replaced, or removed to address the underlying vulnerabilities.

= Can SiteFort help with an already compromised WordPress site? =
Yes. SiteFort can identify malware, suspicious administrator accounts, injected content, exposed files, and other indicators of compromise. Free includes file quarantine, while Pro adds one-click repair and clean-file restore for supported files. Securewp expert cleanup is also available for incidents requiring hands-on investigation.

= Is SiteFort suitable for shared or managed WordPress hosting? =
Yes. SiteFort supports shared hosting, managed WordPress hosting, VPS, dedicated servers, Apache, Nginx, LiteSpeed, and Cloudflare-proxied environments. Hash-first verification and cloud-assisted deep analysis help reduce scan workload on the hosting server.

= Is SiteFort Console required? =
No. Site-level security features are available directly from the WordPress dashboard. SiteFort Console is optional for centralized multi-site visibility, reporting, alert routing, uptime and SSL monitoring, and team workflows.

= Do I need a SiteFort account? =
No account is required for local security hardening, firewall controls, login protection, or 2FA.
A free SiteFort account is required for cloud-assisted scanning, vulnerability checks, and network threat protection. No paid subscription is required.

= How is SiteFort Pro activated? =
Open **SiteFort > Settings > License and Plan** and activate using the email address associated with the purchase or a license key. An existing free license associated with the same email upgrades in place.

== Screenshots ==

1. **Security Dashboard:** Site health, malware status, known vulnerabilities, blocked requests, and security issues that need attention.
2. **WordPress Malware Scanner:** Security scan progress and findings across files, malware, accounts, content, reputation, vulnerabilities, and remediation actions.
3. **Firewall Traffic Log:** Blocked requests overview, attack sources, matched firewall rules, and IP management actions.
4. **Firewall & Bot Protection:** Exploit protection, malicious scanner blocking, bot filtering presets, network threat intelligence, rate limiting, and Cloudflare integration.
5. **Login Security:** Custom login URL, login attempt limits, CAPTCHA protection, and password policies.
6. **Two-Factor Authentication:** Role-based 2FA, authenticator app setup, email codes, trusted browsers and recovery codes.
7. **WordPress Hardening:** User enumeration protection, REST API restrictions, Application Password controls, and file editor protection.
8. **Server-Side Hardening:** Sensitive file protection, PHP execution restrictions, XML-RPC controls, and server-side security settings.
9. **Vulnerability Scanner:** Vulnerable WordPress core, plugins, and themes with severity ratings, CVE details, and available fixes.
10. **Firewall Rules:** IP and CIDR rules, country blocking, bot controls, and user-agent blocking.
11. **Security Audit Log:** Login activity, account changes, plugin and theme events, and security settings changes.
12. **SiteFort Console:** Manage connected WordPress sites, review scans and vulnerabilities, and monitor alerts, uptime, and SSL status.

== External services ==

SiteFort uses external services only for features that require them, including license activation, cloud-assisted malware analysis, vulnerability and firewall intelligence, reputation checks, optional Console sync, CAPTCHA, GeoIP, Cloudflare Sync, and administrator-configured notifications.

Optional integrations are not contacted unless they are enabled or used.

= SiteFort Cloud =

* **Servers:** securewp.net, intel.securewp.net, console.securewp.net
* **Used for:** Account activation, cloud malware analysis, vulnerability and reputation checks, Network Threat Protection, Exploit Protection rule updates, file repair, and optional Console sync.
* **Data sent:** Depending on the features used, SiteFort may send account email, license credentials, site URL, WordPress and plugin versions, installed components and versions, file hashes, scan findings, vulnerability and reputation results, attacker IP addresses, security events, and relevant configuration metadata.
* **Malware scanning:** File hashes are checked first. Only unknown or suspicious files may be uploaded for cloud analysis and are deleted after processing. Database checks run locally. Sensitive configuration values are removed before uploading `wp-config.php`.
* **Reputation checks:** External URLs and domains are hashed locally. SiteFort checks four-byte SHA-256 prefixes and sends full hashes only for possible matches. Plaintext URLs, database content, credentials, and query strings are not uploaded for this check. Temporary lookup data is cleared after scanning.
* **Firewall IP verification:** Works without an account. SiteFort uses a signed test request through intel.securewp.net to identify the correct visitor IP header, including when the site operates behind a proxy or CDN.
* **Network Threat Protection:** Requires a connected SiteFort account. SiteFort receives signed threat lists of known malicious IPs and ranges and shares detected attacking IPs with relevant security event details to improve protection across the network. Reports do not include request contents, passwords, cookies, or form data. Submitted reports are evaluated before contributing to network-wide blocking.
* **Temporary storage:** SiteFort Cloud may provide temporary `*.amazonaws.com` URLs for malware analysis and clean-file restoration.
* **Privacy:** https://securewp.net/privacy-policy/
* **Terms:** https://securewp.net/terms-and-conditions/
* **Storage provider policies:** AWS: https://aws.amazon.com/privacy/ and https://aws.amazon.com/service-terms/; Cloudflare: https://www.cloudflare.com/privacypolicy/ and https://www.cloudflare.com/website-terms/


= Optional integrations =

* **MaxMind GeoLite2** (download.maxmind.com): Used only when an administrator downloads or updates the local GeoIP database. The configured MaxMind account ID and license key are sent to MaxMind. Visitor IP addresses are resolved locally and are not sent to MaxMind during normal requests. Privacy: https://www.maxmind.com/en/privacy-policy Terms: https://www.maxmind.com/en/geolite2/eula

* **Have I Been Pwned Passwords** (api.pwnedpasswords.com): Used for breached-password checks when enabled. SiteFort sends only the first 5 characters of the SHA-1 password hash. Full passwords and full hashes are not sent. Privacy: https://haveibeenpwned.com/Privacy Terms: https://haveibeenpwned.com/TermsOfUse

* **Google reCAPTCHA** (www.google.com) and **Cloudflare Turnstile** (challenges.cloudflare.com): Used only when selected and configured for CAPTCHA protection. The selected provider receives the challenge token, site key, and visitor or browser data required to process the challenge. Policies: https://policies.google.com/privacy https://policies.google.com/terms https://www.cloudflare.com/turnstile-privacy-policy/ https://www.cloudflare.com/website-terms/

* **Cloudflare API** (api.cloudflare.com): Used only when Cloudflare Sync is enabled. SiteFort sends the Zone ID, API token or credentials, zone details, blocked IP addresses, country rules, selected user-agent rules, and firewall rule data required for synchronization. Privacy: https://www.cloudflare.com/privacypolicy/ Terms: https://www.cloudflare.com/website-terms/

* **Notification webhooks:** Security alerts may be sent to Slack (hooks.slack.com), Discord (discord.com, discordapp.com), or a custom HTTPS webhook configured by the administrator. Payloads may include site name, site URL, event type, severity, scan counts, vulnerability names, CVE identifiers, firewall counts, usernames, IP addresses, browser names, action URLs, timestamps, and event details. Slack policies: https://slack.com/trust/privacy/privacy-policy https://slack.com/terms-of-service/user Discord policies: https://discord.com/privacy https://discord.com/terms

= Local site checks =

Some SiteFort checks send loopback requests to the protected site's own public URL, including security-header and public-file exposure checks. These requests contact the protected site itself, not a third-party service.

== Changelog ==

= 2.1.7 - 2026-12-01 =
* Fixed text weights looking different in Chrome and Firefox on Windows.
* Clearer and easier two-factor setup on profile pages.

= 2.1.6 - 2026-12-01 =
* Fixed the audit log showing successful logins as "Not signed in" and logouts as "unknown".
* Fixed icons and illustrations shipped with popular plugins being reported as suspicious image files.
* Deep scans now catch more script and PHP code hidden in SVG and image files.
* Fixed the Scanner page slowing down, and some files uploading twice, on sites where the background scan worker cannot run.

= 2.1.5 - 2026-11-25 =
* Fixed white-label logos not being used when the logo was the only branding set.
* Fixed wide white-label logos looking squashed in lockout and firewall alert emails.

= 2.1.4 - 2026-11-23 =
* The audit log flags changes to published content made without permission or with no user signed in.
* Audit entries show how content changes were made and keep usernames after accounts are deleted.
* The Audit Log page shows logging settings and warns when events are saved only to files.
* Clearer scan, license and two-factor setup messages, including help with email delivery errors.

= 2.1.3 - 2026-11-19 =
* Two-factor policy changes now save automatically. No Save button needed.
* Far fewer background requests to SiteFort Console for console enabled sites.
* Fixed some Console updates waiting until the next admin visit.
* Exploit Protection keeps its last rules when SiteFort Intelligence can't be reached or a license lapses.
* Exploit Protection now fully checks large form submissions and uploads.
* Removed three database tables SiteFort no longer needs.

= 2.1.2 - 2026-11-18 =
* Fixed custom login URLs and two-factor sign-in on Pantheon and similar hosts.
* Devices remembered for two-factor sign-in will ask for a code once after this update.

= 2.1.1 - 2026-11-18 =
* Fixed custom login URLs showing a cached blocked-login page when the LiteSpeed Cache "Cache Login Page" option is enabled.
* Prevented page caches from storing SiteFort block pages.
* Fixed blocked requests returning the wrong HTTP status code. 404 flood limiting now returns 429 instead of 404, and the related PHP 8.5 warning no longer appears.
* Fixed PHP 8.5 deprecation notices during malware scans.

= 2.1.0 - 2026-11-17 =
* Added Exploit Protection to block attacks targeting selected known WordPress, plugin, and theme vulnerabilities, along with common exploit payloads.
* Consolidated malicious scanner detection and repeat-offender blocking under Exploit Protection.
* Added a targeted allow action in Firewall Activity for incorrectly blocked requests.
* Fixed scan results showing old "Modified file" findings after a plugin, theme or WordPress update.
* Repair now stops if the plugin or theme was updated after the scan, so it can't restore a file from the older version.
* Fixed scans failing to save results on sites with older database servers, which also prevented findings from being ignored.

= 2.0.5 - 2026-11-04 =
* Made license activation and email verification clearer and easier to use.
* Updated the SiteFort logo in the admin menu, block pages and emails.

= 2.0.4 - 2026-11-03 =
* Fixed settings import losing firewall rules that span multiple lines.
* Fixed blocked IPs from SiteFort Console presets not being applied.
* Temporary IP bans now stay on site and are no longer sent to SiteFort Console.
* Settings export now includes custom login URL and notification emails. Passwords, keys and connections stay on each site.

= 2.0.3 - 2026-10-30 =
* Fixed scans uploading every file when the cloud service was briefly unavailable.
* Fixed long scans stopping or skipping files that had scan credits.
* Improved scan recovery from temporary database errors.
* Improved SiteFort Console syncing to follow the connection setting in Settings > Integrations.
* Added Mark as Fixed for scan findings in SiteFort Console.

= 2.0.2 - 2026-10-28 =
* Improved account lockouts to prevent failed attempts elsewhere from blocking previously signed-in browsers. Failed 2FA lockouts still apply to all browsers.
* Added a Wordfence 2FA migration tool to import existing authenticator setups and unused recovery codes without requiring users to reconfigure their apps.
* Reorganized Login Security with separate Settings and Lockouts tabs and dedicated login attempt controls.
* Improved lockout management with clearer reasons, expiry countdowns, and Audit Log links.
* Refined the Dashboard, Firewall Traffic Log, and security settings for better usability and consistency.

= 2.0.1 - 2026-10-24 =
* Fixed an issue where scans could remain in progress indefinitely. Scans that exceed the maximum run time now stop while preserving any results found so far.

= 2.0.0 - 2026-10-24 =
* Added WordPress Multisite support. Manage security settings for the network from Network Admin and connect the network to SiteFort Console with a single account. New sites inherit the network's protection settings.
* Extended database scans to all sites in a multisite network. Interrupted scans resume from their last saved progress.
* Renamed Community IP Blocklist to Network Threat Protection. Connect your site to a SiteFort account to receive threat intelligence updates. The threat list is downloaded only when it changes.
* Added support for updating plugins and deactivating them across a network from SiteFort Console. Plugin activation and theme changes remain under local control in Network Admin.
* Standardized settings screens and added warnings when leaving a page with unsaved changes.
* Fixed scan exclusions such as wp-content/cache/* being ignored when entered without a leading slash.
* Updated the Audit Log to identify events from deleted user accounts rather than attribute them to "System".
* Improved security-key recovery after an interrupted update and strengthened verification of incoming requests.

== Upgrade Notice ==

= 2.1.7 =
Makes text look the same in Chrome and Firefox on Windows, and makes two-factor setup and account management clearer and easier.
