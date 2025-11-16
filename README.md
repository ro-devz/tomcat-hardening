# Apache Tomcat Configuration Audit Script

**Author:** Romane Devezeaux de Lavergne  
**Date:** November 2025  
## 📋 Overview

This script performs an automated security audit of Apache Tomcat 10 installations by analyzing configuration files and runtime settings against industry best practices.
## 🔧 Requirements

### System Requirements

- **Operating System:** Linux (tested on Ubuntu 24.04 LTS)
- **Python Version:** Python 3.6 or higher
- **Privileges:** Must be run with `sudo` for full system access
- **Apache Tomcat:** Version 10.1.x (tested on 10.1.49)

### Python Dependencies
The script uses only standard library modules:

- `xml.etree.ElementTree` - XML parsing
- `subprocess` - System command execution
- `argparse` - Command-line argument parsing
- `os` - File system operations
- `sys` - System-specific functions

**No external packages required** - runs with standard Python 3 installation.

### System Tools Required

The following tools must be available on the system:
- `ps` - Process listing
- `find` - File search
- `grep` - Text pattern matching
- `curl` - HTTP requests (for HTTPS redirection check)
- `openssl` - TLS protocol verification

## 📦 Installation

### 1. Download the Script

Available in this folder.

### 2. Make Script Executable

```bash
chmod +x tomcat_audit.py
```

## ⚙️ Configuration

Before running the script, you may need to adjust the configuration in `tomcat_audit.py` to match your environment.

### Default Configuration

Open the script and locate the `CONFIG` dictionary:

```python
CONFIG = {
    "TOMCAT_BASE": "/opt/tomcat10",
    "SERVER_XML": "/opt/tomcat10/conf/server.xml",
    "WEB_XML": "/opt/tomcat10/conf/web.xml",
    "USERS_XML": "/opt/tomcat10/conf/tomcat-users.xml",
    "MANAGER_CONTEXT_XML": "/opt/tomcat10/webapps/manager/META-INF/context.xml",
    "HOST_MANAGER_CONTEXT_XML": "/opt/tomcat10/webapps/host-manager/META-INF/context.xml",
    "RESULT_FILE": "results/audit_report.txt",
    "SERVICE_ACCOUNT": "tomcat"
}
```

### Customizing for Your Environment

#### 1. Tomcat Installation Path
If Tomcat is installed in a different location:

```python
"TOMCAT_BASE": "/your/custom/path/to/tomcat",
```

#### 2. Service Account Name
If using a different service account name:

```python
"SERVICE_ACCOUNT": "your_tomcat_user",
```

#### 3. Output File Location
To save results to a different location:

```python
"RESULT_FILE": "/path/to/your/audit_report.txt",
```

#### 4. Expected IP Restrictions
Configure expected IP ranges for manager access:

```python
REMOTE_CIDR = {
    "ALLOW": "127.0.0.1,192.168.1.0/24",  # Modify this
    "DENY": "",
}
```

## 🚀 Usage

### Basic Execution

```bash
sudo python3 tomcat_audit.py
```

### Display Help

```bash
python3 tomcat_audit.py -h
# OR
python3 tomcat_audit.py --help
```

### Example Output

```
=== Apache Tomcat Configuration Audit ===
[CHECK] Process owner configuration              COMPLIANT
[CHECK] Files owner configuration                COMPLIANT
[CHECK] Service User Security                    COMPLIANT
[CHECK] Tomcat Folder Permissions                COMPLIANT
[CHECK] Extraneous Web Applications              COMPLIANT
[CHECK] Information Leak Prevention              NON-COMPLIANT
[CHECK] Shutdown port configuration              COMPLIANT
[CHECK] Manager Access Restriction               COMPLIANT
[CHECK] Host-Manager Access Restriction          COMPLIANT
[CHECK] TLS/HTTPS enabled                        COMPLIANT
[CHECK] HTTPS Redirection enabled                COMPLIANT
[CHECK] TLS Protocol Version                     COMPLIANT
[CHECK] Encrypted password configuration         COMPLIANT
[CHECK] Dedicated Admin User                     COMPLIANT

🔒 Compliance Score: 3.93/4 (Hardened)
✅ Results saved to results/audit_report.txt
```

## 📊 Security Checks Performed

The script performs 14 security checks:

|ID|Check|Description|
|---|---|---|
|1|Process Owner|Verifies Tomcat runs under dedicated service account|
|2|File Ownership|Confirms all files owned by service account|
|3|Service Account Security|Ensures non-interactive shell configuration|
|4|Folder Permissions|Validates CIS-compliant permissions on conf, logs, temp, bin, webapps|
|5|Extraneous Web Apps|Checks removal of docs, examples|
|6|Information Leak Prevention|Verifies ErrorReportValve and server header configuration|
|7|Shutdown Port|Ensures shutdown port is disabled (-1)|
|8|Manager Access Restriction|Validates IP restrictions on manager interface|
|9|Host-Manager Access Restriction|Validates IP restrictions on host-manager interface|
|10|TLS/HTTPS Enabled|Confirms SSL connector configuration|
|11|HTTPS Redirection|Verifies HTTP to HTTPS redirect|
|12|TLS Protocol Version|Checks for TLS 1.2+ negotiation|
|13|Password Encryption|Validates CredentialHandler and hashed passwords|
|14|Dedicated Admin User|Ensures proper admin user configuration|

## 📈 Compliance Scoring

The script calculates an overall security score:

|Score|Level|Description|
|---|---|---|
|1.0/4|**Critical**|Major weaknesses; insecure configuration|
|2.0/4|**Weak**|Some controls present; still vulnerable|
|3.0/4|**Moderate**|Several practices implemented; improvement needed|
|4.0/4|**Hardened**|Fully compliant and properly secured|

**Scoring Logic:**

- COMPLIANT check = 1 point
- PARTIAL check = 0.5 points
- NON-COMPLIANT/ERROR = 0 points
- Final score = (total points / 14) × 4

## 📄 Output Files

### Console Output
Real-time display of check results and final score.

### Report File
Detailed report saved to `results/audit_report.txt` (configurable) containing:
- Check-by-check status
- Detailed messages for non-compliant items
- Overall compliance score
- Security level assessment

Example report structure:
```
=== Apache Tomcat Configuration Audit ===

[CHECK] Process owner configuration              COMPLIANT
    -> The Tomcat process is owned by tomcat

[CHECK] Information Leak Prevention              NON-COMPLIANT
    -> ErrorReportValve not configured (missing in server.xml).

Overall Compliance Score: 3.5/4 (Moderate)
```

## 🔍 Troubleshooting

### Common Issues

#### 1. Permission Denied Errors

**Problem:** Script cannot access certain files or execute commands.

**Solution:**

```bash
# Run with sudo
sudo python3 tomcat_audit.py
```

#### 2. Tomcat Process Not Found

**Error:** `Tomcat process not found`

**Solution:**

```bash
# Start Tomcat first
sudo -u tomcat /opt/tomcat10/bin/startup.sh

# Then run audit
sudo python3 tomcat_audit.py
```

#### 3. Service Account Does Not Exist

**Error:** `Service account 'tomcat' does not exist on this system`

**Solution:**

```bash
# Create the service account
sudo useradd -m -U -d /opt/tomcat10 -s /bin/false tomcat

# OR modify CONFIG in script to match your account name
```

#### 5. TLS Check Fails

**Error:** `Could not determine protocol version`

**Solution:**

```bash
# Ensure Tomcat is running with HTTPS enabled
# Check that port 8443 is open
sudo netstat -tlnp | grep 8443

# Verify openssl is installed
which openssl
```

##  Author

**Romane Devezeaux de Lavergne**  
Course: Securing Middleware and Application Servers  
Date: November 2025

---
**Last Updated:** November 16, 2025  
**Script Version:** 1.0  
**Tested On:** Ubuntu 24.04 LTS with Apache Tomcat 10.1.49