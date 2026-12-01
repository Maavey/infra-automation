# 🛡️ Infrastructure Automation Toolkit

<p align="center">
  <b>Transparent and controlled automation for Microsoft infrastructure operations.</b>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Version-2.0.0-blue" />
  <img src="https://img.shields.io/badge/PowerShell-5.1-blue?logo=powershell" />
  <img src="https://img.shields.io/badge/Focus-Microsoft%20Infrastructure-0078D4?logo=microsoft" />
  <img src="https://img.shields.io/badge/Status-Active%20Development-success" />
</p>

---

# 🚀 Overview

Infrastructure Automation Toolkit is a collection of readable PowerShell tools designed to simplify repetitive Microsoft infrastructure operations while maintaining administrator control, transparency and operational safety.

The flagship tool, **Certificate Operations Toolkit (COT)**, provides centralized certificate discovery, health assessment, deployment and verification across local and remote Microsoft infrastructure.

Previously known as Maverick Infrastructure Automation, the project has evolved into a broader infrastructure management initiative.

## Supported Platforms

- Microsoft Exchange
- Internet Information Services (IIS)
- Active Directory Federation Services (AD FS)
- Web Application Proxy (WAP)
- Remote Desktop Services (RDS)
- Local RDP listener certificates
- Hybrid Microsoft environments

All automation remains visible and readable, allowing administrators to review exactly what is being executed.

---

# 🆕 Certificate Operations Toolkit v2.0

Version 2.0 introduces a redesigned architecture focused on centralized certificate management.

**Discover → Select → Deploy → Verify → Report**

| Feature | Supported |
|---|---|
| Local server management | ✅ |
| Multi-server discovery | ✅ |
| Optional server inventory | ✅ |
| Manual server selection | ✅ |
| Shared or individual administrator credentials | ✅ |
| Certificate expiration dashboard | ✅ |
| Individual certificate and service selection | ✅ |
| Multiple replacement PFX files | ✅ |
| Reuse of installed certificates | ✅ |
| Sequential deployment | ✅ |
| Skip individual servers or services | ✅ |
| AD FS farm-aware operations | ✅ |
| WAP published application certificate renewal | ✅ |
| Dedicated WAP trust recovery | ✅ |
| Exchange SMTP STARTTLS certificate observation | ✅ |
| Automatic post-deployment rediscovery | ✅ |
| Before and after comparison | ✅ |
| HTML and CSV reporting | ✅ |

> Version 2.0 is currently a lab-validation release. Validate supported operations in your environment before production deployment.

---

# ⚡ Quick Start

Open Windows PowerShell 5.1 as Administrator.

Review the script before executing it.

```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force
.\Certificate-Operations-Toolkit-v2.0.0.ps1
```

Place replacement `.pfx` or `.p12` files beside the script, or select them during the renewal workflow.

A replacement certificate is not required when performing discovery or expiration auditing.

## Read-Only Discovery

```powershell
.\Certificate-Operations-Toolkit-v2.0.0.ps1 -DiscoveryOnly
```

Discover certificates, inspect expiration dates and generate reports without changing certificate assignments.

## Built-in Self-Test

```powershell
.\Certificate-Operations-Toolkit-v2.0.0.ps1 -SelfTest
```

Runs internal helper tests. This does not replace Windows role-specific testing.

---

# 🖥️ Multi-Server Management

Manage multiple servers from a single administration machine using PowerShell Remoting.

Create an optional `servers.txt` file beside the toolkit.

```text
# Exchange
EXCHANGE01.contoso.com
EXCHANGE02.contoso.com

# Federation
ADFS01.contoso.com
ADFS02.contoso.com

# Web Application Proxy
WAP01.contoso.com

# Remote Desktop
RDS01.contoso.com
```

If the inventory file is not present, the toolkit offers manual server entry or local server management.

## Authentication

Supported authentication options include:

- Current Windows credentials
- Shared administrator credentials
- Individual server credentials
- Kerberos-based domain remoting
- WinRM over HTTPS for appropriately configured DMZ servers

Credentials and PFX passwords are not stored in inventory files or reports.

The toolkit does not automatically enable WinRM, modify TrustedHosts or weaken remote authentication policies.

---

# 🎨 Certificate Health Dashboard

Certificate discovery runs before deployment.

The toolkit identifies supported server roles, installed certificates, configured assignments and available endpoint observations.

Example discovery output:

```text
Server       Service                  Remaining
-----------  -----------------------  ---------
EXCHANGE01   IIS HTTPS 443              180 days
EXCHANGE01   SMTP STARTTLS              180 days
EXCHANGE01   Exchange Backend 444      Protected
ADFS01       Federation SSL               5 days
WAP01        Federation SSL               5 days
WAP01        Published Applications      Expired
RDS01        RD Gateway                  92 days
```

## Certificate Health Indicators

| Color | Meaning |
|---|---|
| 🟢 Green | 30 or more days remaining |
| 🟡 Yellow | 7–29 days remaining |
| 🔴 Red | Expired or less than 7 days remaining |
| ⚪ Gray | Enabled-only, protected or informational |
| Unknown | Certificate usage or status could not be verified |

The toolkit distinguishes configured certificate assignments from certificates observed on actual endpoints where supported.

---

# 🔄 Certificate Renewal Workflow

## 1. Discover

Connect to selected servers and retrieve certificate information, validity dates, service assignments and available health information.

## 2. Select

Choose individual certificates or use expiration-based selection shortcuts:

- EXPIRED
- CRITICAL
- WARNING
- ALL

Select or exclude individual services where supported.

## 3. Choose Replacement

Select a replacement PFX or a compatible certificate already installed on the target server.

Validate certificate dates, private key availability, hostname coverage and certificate chain.

## 4. Review

Display the proposed deployment plan, including affected servers, services and certificate thumbprints.

Shared infrastructure operations require additional scope validation.

## 5. Deploy

Execute approved operations sequentially.

```text
[Y] Apply operation
[S] Skip service
[N] Skip server
[A] Apply remaining approved operations
[Q] Stop deployment
```

## 6. Verify

Perform fresh certificate discovery after deployment rather than relying solely on command completion.

## 7. Report

Generate deployment results and before/after certificate status reports.

---

# 🧩 Platform Capabilities

## 🌐 IIS

- Discover HTTPS bindings and certificate expiration dates
- Select individual eligible HTTPS bindings
- Validate hostname coverage
- Renew ordinary HTTPS bindings on port 443
- Protect Exchange Backend port 444
- Avoid duplicate modifications to Exchange-managed bindings
- Preserve existing certificates

## 📧 Microsoft Exchange

- Discover public, internal and enabled certificates
- Inspect actual IIS certificate assignments
- Distinguish enabled certificates from observed active usage
- Detect explicit SMTP connector certificate configuration
- Observe inbound SMTP STARTTLS certificates
- Renew selected Exchange certificate assignments
- Protect internal transport and Exchange Backend certificates
- Preserve previous certificates for recovery

Exchange may continue displaying old service assignments after successful renewal. The toolkit does not treat these flags alone as proof that an expired certificate is still active.

SMTP observations are specific to the tested network route. Additional mail-flow and client validation may be required.

## 🔐 AD FS

- Automatically discover the exact federation service hostname
- Discover multiple SSL bindings
- Detect Service Communications certificates
- Validate federation hostname coverage
- Test federation metadata HTTPS connectivity
- Support farm-aware deployment with membership safeguards
- Verify certificate assignments after deployment

AD FS token-signing and token-decrypting certificate renewal are outside the current automated scope.

## 🛡️ Web Application Proxy

- Discover federation SSL certificates
- Detect individual published application certificates
- Validate external application hostname coverage
- Renew selected published application certificates
- Validate AD FS connectivity
- Detect configuration and trust failures
- Provide a dedicated WAP trust recovery operation
- Preserve application URLs, authentication settings and backend configuration

Normal certificate renewal does not automatically rebuild healthy WAP trust.

Successful trust recovery and HTTPS connectivity do not replace end-user authentication testing.

## 🖥️ Remote Desktop Services

- Discover RDS deployment certificate assignments
- Detect Connection Broker configuration
- Display expiration information for existing deployment roles
- Renew supported existing certificate roles
- Preserve old certificates

Supported roles include:

- RDWebAccess
- RDRedirector
- RDPublishing
- RDGateway, where present

RDS deployment changes currently require local execution on the Connection Broker.

## 🔑 Local RDP Listener

- Discover existing custom RDP-Tcp listener certificates
- Display certificate thumbprint and expiration
- Validate eligible replacement certificates
- Preserve system and policy-managed certificates
- Require appropriate private key permissions

---

# 📊 Reporting and Auditing

The toolkit generates reports containing:

- Server discovery results
- Installed certificate inventory
- Configured certificate assignments
- Certificate expiration dates
- Before and after comparisons
- Successful operations
- Skipped operations
- Failed or partially completed operations
- Remaining certificate risks

Reports are generated under:

```text
%LOCALAPPDATA%\CertificateOperationsToolkit\Reports\
```

Supported formats include:

- HTML
- CSV
- Console output

The toolkit can also be used purely as a certificate auditing utility without performing renewal.

Reports contain infrastructure metadata and should be handled according to organizational security policies.

---

# 🆓 Free Wildcard Certificate Generation

The project also includes a standalone PowerShell-based wildcard certificate generation utility using:

- Let's Encrypt
- ACME protocol
- Manual DNS-01 challenge validation
- PFX certificate export

## Supported Features

| Feature | Supported |
|---|---|
| Wildcard certificates | ✅ |
| Manual DNS TXT validation | ✅ |
| PFX export | ✅ |
| Custom PFX password | ✅ |
| Readable PowerShell workflow | ✅ |
| DNS API automatic renewal | 🚧 Planned |

## Example Workflow

1. Run the wildcard certificate generation script.
2. Enter the domain name.
3. Create the requested DNS TXT records.
4. Complete domain ownership validation.
5. Generate and export the PFX certificate.
6. Deploy the certificate using Certificate Operations Toolkit.

Certificate validity depends on the certificate authority's current issuance policy.

Wildcard certificates require DNS-based validation, making this approach useful in environments behind reverse proxies, load balancers and web application firewalls.

---

# 🧠 Safety-Oriented Design

Infrastructure automation should reduce operational risk, not introduce unnecessary changes.

The toolkit includes safeguards such as:

- Discovery before modification
- Explicit deployment approval
- Certificate validity and hostname coverage checks
- Private key validation
- Certificate chain validation
- Protected Exchange certificate handling
- Farm and shared configuration awareness
- Sequential deployment
- Skip and stop controls
- Post-deployment verification
- Configuration reference reports
- Preservation of previous certificates

## What the Toolkit Does Not Automatically Change

- DNS records or hosts files
- Group Policy
- Trusted Root certificates
- TLS protocols or cipher suites
- WAP authentication modes
- Protected Exchange certificates
- AD FS token-signing certificates
- Existing certificates through automatic deletion

The toolkit does not automatically reboot servers or restart running services.

Native Microsoft management commands may nevertheless have service-level or infrastructure-wide effects.

---

# 📋 Requirements

- Windows PowerShell 5.1
- Appropriate administrative permissions
- Supported Microsoft server roles and management modules
- Exchange Management Shell where required
- Configured PowerShell Remoting for remote management
- Network connectivity between the administration machine and target servers
- Valid replacement certificates for renewal operations

DMZ and workgroup environments may require separately configured WinRM HTTPS connectivity.

---

# ⚠️ Current Limitations

- Version 2.0 requires environment-specific lab validation.
- Automatic rollback is not currently implemented.
- Persistent deployment resume is not currently implemented.
- RDS deployment renewal requires local Connection Broker execution.
- Ambiguous or incomplete shared infrastructure configurations may block deployment.
- SMTP certificate observations are specific to the tested route.
- External application authentication must be verified independently.
- Remote role management depends on server configuration, permissions and supported management cmdlets.
- Reports provide configuration references rather than complete restorable backups.

Old certificates are preserved to support administrator-managed recovery procedures.

---

# 🔍 Philosophy

This project intentionally avoids:

- Hidden binaries
- Obfuscated scripts
- Forced telemetry
- Opaque installers
- Credential collection websites
- Unapproved infrastructure changes

Administrators should always be able to understand and review the automation executed on production systems.

---

# 🛣️ Roadmap

## Certificate Management

- Script version checking
- Optional update downloads
- DNS provider API integrations
- Automated ACME renewal workflows
- Scheduled certificate expiration monitoring
- Email and webhook notifications
- Persistent centralized certificate inventory
- Public endpoint certificate validation
- F5 and load balancer certificate mismatch detection
- Expanded TLS validation
- Optional certificate cleanup assistant
- Controlled rollback workflows
- Persistent deployment resume
- Additional deployment validation

## Infrastructure Automation

- Active Directory health assessments
- Exchange infrastructure health checks
- Microsoft 365 administration
- Hybrid identity management
- Infrastructure reporting and auditing
- Scheduled maintenance workflows
- Additional PowerShell operational utilities

---

# 💼 Enterprise Automation

Infrastructure Automation Toolkit is not limited to certificate management.

The broader goal is to simplify Microsoft infrastructure operations through transparent, maintainable and administrator-friendly automation.

Typical use cases include:

- Reducing repetitive administration
- Standardizing deployment procedures
- Minimizing human error
- Simplifying infrastructure maintenance
- Managing certificate lifecycles
- Auditing Microsoft environments
- Automating hybrid infrastructure operations
- Improving operational visibility

---

# ⚠️ Disclaimer

Always review and validate scripts in a non-production environment before applying changes to production infrastructure.

Administrators are responsible for verifying compatibility, permissions, backups, maintenance requirements and recovery procedures.

This software is provided as-is, without warranty. The authors are not responsible for service interruptions, data loss or configuration issues resulting from its use.

---

# 🤝 Contributions

Suggestions, improvements, bug reports and contributions are welcome.

When reporting an issue, please include:

- Toolkit version
- Windows Server version
- Affected Microsoft server role
- Local or remote execution mode
- Relevant error messages
- Steps to reproduce the issue

Remove sensitive infrastructure details, credentials and certificate private keys before sharing diagnostic information.

---

# 👤 Author

**Infrastructure Automation Toolkit**

Created and maintained by **Ralph**

---

# ☕ Support the Project

If this project simplifies your operational workload or saves you time during infrastructure deployments and maintenance, consider supporting its continued development.

Your support helps fund new automation features, enterprise integrations, testing and ongoing maintenance.

[![Support via PayPal](https://img.shields.io/badge/Support-PayPal-00457C?logo=paypal&logoColor=white)](https://www.paypal.com/donate/?hosted_button_id=HV9H8JQ6XHGZY)

---

# 📄 License

Refer to the repository's LICENSE file for licensing terms.
