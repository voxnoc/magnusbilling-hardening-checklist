# MagnusBilling hardening checklist

A 15-point operational reference for MagnusBilling and Asterisk. Start with the checks that apply to your Linux deployment. The example paths are common on Debian installations. The Ubuntu SSH note covers hosts that use Ubuntu 24.04 socket activation.

Run the inspection commands on systems you administer. Review output privately, as listeners, endpoint names, logs and backup paths can identify your network or users. A missing command, permission error or empty filtered result needs investigation. Before any change, preserve the existing configuration, keep a recovery session or console available, and rehearse rollback in an isolated environment.

## 1. Record the release and patch baseline

Record the exact application build from the panel or your release manifest. Match it to upstream and check OS package security status with your distribution's advisories. The local package inventory may omit Asterisk or PHP installed from source.

```sh
grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release
sudo asterisk -rx 'core show version'
dpkg-query -W -f='${binary:Package}\t${Version}\t${db:Status-Abbrev}\n' asterisk mariadb-server php openssh-server
```

Upstream provides critical, security and compatibility fixes for supported MB7 installations through **31 December 2026**. Legacy CentOS 7 installations are already unsupported. The supported MB7-to-MB8 path uses a fresh Debian installation with Asterisk 20 and PJSIP. The [NVD record for CVE-2023-30258](https://nvd.nist.gov/vuln/detail/CVE-2023-30258) lists affected versions through 7.3.0. Confirm remediation or a documented backport with your supplier if the recorded build falls in that range. [MagnusBilling release lifecycle](https://github.com/magnussolution/magnusbilling/blob/source/wiki/en/lifecycle.rst) · [VoxNOC migration steps](https://voxnoc.com/knowledge/magnusbilling-7-to-8-migration-steps)

## 2. Restrict administrative panel access

Place administrative access behind an approved VPN, trusted network, or access gateway. Require HTTPS, rotate initial credentials, assign named operator accounts with only the roles they need, and retire unused accounts. If some panel paths serve ordinary users, apply restrictions to the administrative surface and check both access paths.

```sh
sudo ss -ltnp
# If Apache is the panel web server
sudo apache2ctl -S
```

Compare listener and vhost output with the active reverse proxy or web-server rules, certificate handling, upstream access policy and access records. [MagnusBilling installation verification](https://github.com/magnussolution/magnusbilling/blob/source/wiki/en/get_started/quick_install.rst) · [Apache address-based access control](https://httpd.apache.org/docs/2.4/mod/mod_authz_host.html) · [VoxNOC readiness assessment](https://voxnoc.com/readiness-check)

## 3. Verify SSH service and socket policy

Confirm that named operator accounts can use keys before tightening authentication. Review root login, password and keyboard-interactive policy, source restrictions and any `Match` overrides. Use `sshd -T -C` with the relevant connection attributes when testing policy for a specific account or path.

```sh
sudo sshd -t
sudo sshd -T | grep -E '^(port|listenaddress|permitrootlogin|passwordauthentication|kbdinteractiveauthentication|pubkeyauthentication) '
systemctl show ssh.socket --property=LoadState,ActiveState,Listen
sudo ss -ltnp
```

On Ubuntu 24.04, the OpenSSH systemd generator reads `sshd_config` and its drop-ins to configure `ssh.socket` when socket activation is in use. Compare the socket's effective `Listen` property and the live listener with `sshd -T`. Check for systemd overrides and service mode on upgraded or customized hosts. Keep a console and an existing session available for any later access change. [Ubuntu 24.04 release notes](https://documentation.ubuntu.com/release-notes/24.04/) · [OpenSSH sshd manual](https://man.openbsd.org/sshd) · [VoxNOC MagnusBilling support](https://voxnoc.com/magnusbilling-support)

## 4. Reconcile firewall policy with listeners

The current MagnusBilling 8 installer enables firewalld. First identify the manager that controls your host. Service states help identify the frontend. The socket inventory shows where local processes listen. Review the active firewall rules separately to determine which sources are permitted.

```sh
systemctl is-active firewalld.service
systemctl is-active ufw.service
sudo ss -lntup
sudo grep -Ei '^[[:space:]]*(rtpstart|rtpend)[[:space:]]*=' /etc/asterisk/rtp.conf
```

If firewalld manages the host, review the interface and source bindings, the default zone, and the runtime rules for each relevant zone. In the last command, replace `public` with the actual zone. Check its target, services, ports and rich rules.

```sh
sudo firewall-cmd --get-active-zones
sudo firewall-cmd --get-default-zone
sudo firewall-cmd --zone=public --list-all
```

If UFW manages the host, confirm its own active status and inspect the configured rules. Use the [commented UFW baseline](templates/ufw-baseline.sh.example) as a separate dry-run reference for UFW deployments.

```sh
sudo ufw status verbose
sudo ufw show added
```

If the host uses nftables, optionally inspect the kernel rules in the current network namespace. Review legacy iptables rules, other namespaces and upstream controls separately where applicable.

```sh
sudo nft -n list ruleset
```

For the ingress policy, allow only required sources and services. Map administrator, handset and carrier networks to the exact SIP transports and RTP ranges in use. Read any included RTP configuration and check both address families. Keep AMI and database access private and preserve recovery access before making any changes. [MagnusBilling 8 installer reference](https://github.com/magnussolution/magnusbilling/blob/source/script/install.sh) · [firewalld commands](https://firewalld.org/documentation/man-pages/firewall-cmd.html) · [UFW manual](https://manpages.ubuntu.com/manpages/noble/man8/ufw.8.html) · [nftables manual](https://netfilter.org/projects/nftables/manpage.html) · [Asterisk RTP configuration](https://github.com/asterisk/asterisk/blob/20/configs/samples/rtp.conf.sample) · [VoxNOC migration planning](https://voxnoc.com/knowledge/magnusbilling-7-to-8-migration-steps)

## 5. Check guest access on legacy chan_sip

If `chan_sip.so` is loaded, check for `Allow unknown access: No` (`allowguest=no`) and `Always auth rejects: Yes` (`alwaysauthreject=yes`). Review the configured public or inbound context separately so that guest traffic cannot reach privileged dialplan entries.

```sh
sudo asterisk -rx 'module show like chan_sip.so'
# If the legacy driver is loaded
sudo asterisk -rx 'sip show settings' | grep -Ei 'allow unknown access|always auth rejects'
```

These settings apply to chan_sip. Use the endpoint checks below for PJSIP. Asterisk removed chan_sip in version 21. [Asterisk 13 chan_sip command implementation](https://github.com/asterisk/asterisk/blob/13/channels/chan_sip.c) · [Asterisk chan_sip overview](https://docs.asterisk.org/Configuration/Channel-Drivers/SIP/Configuring-chan_sip/) · [VoxNOC guide to the MB8 SIP driver change](https://voxnoc.com/knowledge/magnusbilling-7-to-8-migration-steps)

## 6. Review PJSIP endpoint access and dialplan contexts

Require endpoint authentication for user devices and use unique secrets. For intentionally IP-identified carrier peers, verify the approved source ranges, endpoint identification and a dedicated inbound context. Unmatched requests should not have a path to privileged dialing contexts.

```sh
sudo asterisk -rx 'pjsip show endpoints'
# Replace YOUR_ENDPOINT with a local endpoint ID from the listing
sudo asterisk -rx 'pjsip show endpoint YOUR_ENDPOINT'
```

Inspect the effective authentication reference, identify rules, ACL and context on representative endpoints. Include settings generated through Realtime in the review. Keep endpoint output private. [Asterisk PJSIP configuration relationships](https://docs.asterisk.org/Configuration/Channel-Drivers/SIP/Configuring-res_pjsip/PJSIP-Configuration-Sections-and-Relationships/) · [VoxNOC MB8 endpoint migration guide](https://voxnoc.com/knowledge/magnusbilling-7-to-8-migration-steps)

## 7. Verify the PJSIP NAT boundary

On a host behind NAT, verify the intended local bind and local subnets, advertised signaling and media addresses, and RTP policy. Review symmetric RTP, source-port responses and contact rewriting per endpoint. Keep media anchored where the topology requires it.

```sh
sudo asterisk -rx 'pjsip show transports'
# Replace YOUR_TRANSPORT with a local transport ID from the listing
sudo asterisk -rx 'pjsip show transport YOUR_TRANSPORT'
```

The [commented PJSIP NAT example](templates/pjsip-nat.conf.example) shows the transport and endpoint settings separately. Replace documentation addresses and merge into the operator-owned configuration. Transport changes can require a full Asterisk restart. Confirm registration and both audio directions on authorized test endpoints in an isolated maintenance rehearsal. [Asterisk PJSIP NAT guide](https://docs.asterisk.org/Configuration/Channel-Drivers/SIP/Configuring-res_pjsip/Configuring-res_pjsip-to-work-through-NAT/) · [VoxNOC migration and call verification guide](https://voxnoc.com/knowledge/magnusbilling-7-to-8-migration-steps)

## 8. Contain Asterisk Manager Interface access

Keep AMI on loopback for local-only applications. If an approved remote integration needs it, use a dedicated private management path, restrictive ACLs and narrowly scoped AMI accounts. Check normal TCP, TLS and any HTTP transport. Grant the `command` write class only where the integration requires it.

```sh
sudo asterisk -rx 'manager show settings'
sudo asterisk -rx 'manager show users'
sudo ss -ltnp
```

Compare the configured AMI ports with the active listeners and upstream policy. Review AMI client ACLs and read-write class settings privately without copying the credential file. [Asterisk AMI configuration reference](https://docs.asterisk.org/Configuration/Interfaces/Asterisk-Manager-Interface-AMI/AMI-v2-Specification/) · [VoxNOC exposure assessment](https://voxnoc.com/readiness-check)

## 9. Contain MariaDB access

Prefer a Unix socket or loopback where all database clients run locally. Where the database is separate, allow only approved application sources over the private network and review TLS and database account grants. Compare the actual port and listener across IPv4 and IPv6.

```sh
# Use existing authorized local socket access
sudo mariadb --no-defaults --protocol=SOCKET --batch --execute="SHOW GLOBAL VARIABLES WHERE Variable_name IN ('bind_address','skip_networking','socket','port');"
sudo ss -ltnp
```

If socket authentication or a non-default socket requires a different invocation, use your existing authorized local procedure. Keep credentials out of shell arguments and logs. [MariaDB network configuration](https://mariadb.com/docs/server/mariadb-quickstart-guides/mariadb-remote-connection-guide) · [MariaDB SHOW VARIABLES](https://mariadb.com/docs/server/reference/sql-statements/administrative-sql-statements/show/show-variables) · [VoxNOC readiness assessment](https://voxnoc.com/readiness-check)

## 10. Verify the Fail2ban SIP jail

Check that the service reads the expected Asterisk log or journal, the upstream filter matches sample authentication failures, and the ban action covers the SIP transports you actually use. Review the retry window and shared egress addresses so one misconfigured handset does not interrupt unrelated users.

```sh
sudo fail2ban-client -t
sudo fail2ban-client status
# Replace the jail name with the active SIP jail from the listing
sudo fail2ban-client status magnusbilling-sip
sudo asterisk -rx 'logger show channels'
```

The [disabled SIP jail](templates/asterisk-sip.local.example) assumes UDP and a file backend that reads `/var/log/asterisk/messages`. If the host uses a journal backend, confirm its journal match and omit the file log path from the journal configuration. Use `fail2ban-regex` against a sanitized sample in an isolated environment. [Upstream Asterisk filter](https://github.com/fail2ban/fail2ban/blob/master/config/filter.d/asterisk.conf) · [Fail2ban client manual](https://github.com/fail2ban/fail2ban/blob/master/man/fail2ban-client.1) · [VoxNOC configuration support](https://voxnoc.com/magnusbilling-support)

## 11. Protect configuration and application files

Check who can read the database configuration and write application code. The upstream installers use `0640 root:asterisk` for `res_config_mysql.conf`. Confirm the actual identity of the web, scheduler and Asterisk processes and give each the minimum access it needs. Review private writable directories separately from executable application code.

```sh
sudo stat -c '%A %a %U:%G %n' -- /etc/asterisk/res_config_mysql.conf /var/www/html/mbilling
sudo namei -l /etc/asterisk/res_config_mysql.conf /var/www/html/mbilling
```

Keep credential files and data directories outside HTTP access. Review ACLs, parent-directory permissions and deployment-specific writable paths before changing ownership or mode. [MagnusBilling 8 installer reference](https://github.com/magnussolution/magnusbilling/blob/source/script/install.sh) · [VoxNOC MagnusBilling support](https://voxnoc.com/magnusbilling-support)

## 12. Verify ownership and creation of runtime directories

Inspect `/run/mysqld` and `/run/magnus`. A service `RuntimeDirectory=` or existing vendor tmpfiles rule may already manage them. Confirm which identities need access and when each directory needs to exist after boot.

```sh
sudo stat -c '%A %a %U:%G %n' -- /run/mysqld /run/magnus
systemctl show mariadb.service asterisk.service --property=Id,LoadState,User,Group,RuntimeDirectory
systemd-tmpfiles --cat-config | grep -E '^[[:space:]]*[^#[:space:]]+[[:space:]]+(/var)?/run/(mysqld|magnus)([[:space:]]|$)'
```

If a consuming service needs a path that has no existing owner, review the [commented tmpfiles.d reference](templates/magnusbilling-runtime.conf.example). Set the needed service identities and narrowest working permissions. Validate recreation and service access on an isolated boot. [systemd tmpfiles.d manual](https://www.freedesktop.org/software/systemd/man/latest/tmpfiles.d.html) · [systemd service execution settings](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html) · [VoxNOC recovery guide](https://voxnoc.com/knowledge/magnusbilling-backup-restore)

## 13. Check logging and operator alert coverage

Verify that the daemon records useful service and authentication events. Check that logs rotate with access controls and that monitoring covers Asterisk, database and panel availability. Review who receives alerts and the escalation path privately. Use an approved, isolated alert exercise to verify delivery.

```sh
sudo asterisk -rx 'logger show channels'
systemctl --failed --no-pager
sudo journalctl -u asterisk.service -u mariadb.service --since=-1h -p warning -n 30 --no-pager
```

Some packages log primarily to files. Read the configured destinations and redact operational metadata before sharing excerpts. [Asterisk logging commands](https://docs.asterisk.org/Operation/Logging/Basic-Logging-Commands/) · [VoxNOC support and monitoring scope](https://voxnoc.com/magnusbilling-support)

## 14. Verify required scheduled jobs

Compare the scheduler's effective inventory with the installer for the recorded build and the features you use. Check root and any deployed service-user entries, system crontabs, and timer-based alternatives. Confirm task recency and success from logs or artifacts.

```sh
# Example counts for the vendor application path, without printing cron contents
sudo crontab -u root -l | grep -Ec '^[[:space:]]*[^#[:space:]].*/mbilling/cron\.php([[:space:]]|$)'
sudo grep -rEc '^[[:space:]]*[^#[:space:]].*/mbilling/cron\.php([[:space:]]|$)' /etc/crontab /etc/cron.d
systemctl list-timers --all --no-pager
```

A count assists reconciliation. Verify task names, schedules, execution identities and duplicates locally. For a different application path or scheduler, use the equivalent read-only inventory. [MagnusBilling 7 installer reference](https://github.com/magnussolution/magnusbilling7/blob/source/script/install.sh) · [MagnusBilling 8 installer reference](https://github.com/magnussolution/magnusbilling/blob/source/script/install.sh) · [VoxNOC migration checks](https://voxnoc.com/knowledge/magnusbilling-7-to-8-migration-steps)

## 15. Prove off-site backup and isolated recovery

Verify a recent local artifact, an independently retrievable encrypted off-site copy, access to the recovery key and the most recent restore exercise. Include the database, required service configuration, generated application state and any stored media needed by your workflow. Record recovery timing and whether the recovered panel, Asterisk, billing and data passed the agreed checks.

```sh
# Replace with the path of the latest expected local artifact
stat -c '%y %s %n' -- /absolute/path/to/latest/backup
```

Compare this result with the approved backup system's off-site transfer receipt and a restore record from an isolated target. A local file timestamp only verifies local presence and recency. [MariaDB backup and import reference](https://mariadb.com/docs/server/clients-and-utilities/backup-restore-and-import-clients/mariadb-dump) · [VoxNOC backup and restore walkthrough](https://voxnoc.com/knowledge/magnusbilling-backup-restore)

## Validate the reference files

Run from the repository root with Python 3.10 or newer. The default check uses only local files. The online option additionally sends HTTPS GET requests to the published documentation URLs.

```sh
python -B scripts/validate.py
python -B -m unittest discover -s tests -v
python -B scripts/validate.py --online
```

The validator checks the checklist structure, template syntax and inactive defaults, and link destinations. Use the local inspection commands above to verify effective host policy.

[MIT license](LICENSE) · [Security reporting](SECURITY.md)

## Automated Read-Only Smoke Check (Dec 2026 CVEs & Survival Signals)

Verify code-level patch markers for `CVE-2026-83804`, `CVE-2026-151096`, `CVE-2026-151097`, and `CVE-2023-30258` plus exposed 5038/3306, Fail2Ban PJSIP silence, and `sshd -T` locally with [`voxnoc/mb-check`](https://github.com/voxnoc/mb-check) (single-file MIT bash script, zero writes, zero outbound traffic).
