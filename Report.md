# Apache Tomcat Configuration Audit Project

**Author:** Romane Devezeaux de Lavergne  
**Date:** November 2025  
**Language:** Python 3  
**Apache Tomcat version**: v10.1.49

# Table of Contents
- [[#1. Introduction|Introduction]]
    - [[#1.1 Project Overview|Project Overview]]
    - [[#1.2 Scope|Scope]]
- [[#2. Objectives|Objectives]]
- [[#3. Methodology|Methodology]]
    - [[#3.1 Audit Process Overview|Audit Process Overview]]
- [[#4. Security Checks Overview|Security Checks Overview]]
    - [[#4.0 Configuration Used by the Audit Script|Configuration Used by the Audit Script]]
    - [[#4.1 Tomcat process owner|Tomcat process owner]]
    - [[#4.2 Tomcat installation directory owner|Tomcat installation directory owner]]
    - [[#4.3 Security of the dedicated service account|Security of the dedicated service account]]
    - [[#4.4 Tomcat Folder Permissions|Tomcat Folder Permissions]]
    - [[#4.5. Default Web Application Docs, example|Default Web Application: Docs, example]]
    - [[#4.6 Information Leak Prevention|Information Leak Prevention]]
    - [[#4.7 Shutdown Port|Shutdown Port]]
    - [[#4.8 Management Interface Restriction|Management Interface Restriction]]
    - [[#4.9 Host Manager Interface Restriction|Host Manager Interface Restriction]]
    - [[#4.10. TLS/HTTPS Enabled|TLS/HTTPS Enabled]]
    - [[#4.11. HTTPS Redirection|HTTPS Redirection]]
    - [[#4.12. TLS Protocol Version|TLS Protocol Version]]
    - [[#4.13. Encrypted password in tomcat-users.xml|Encrypted password in tomcat-users.xml]]
    - [[#4.14. Dedicated Administrative User and Role Definition|Dedicated Administrative User and Role Definition]]
- [[#5. Script Description|Script Description]]
    - [[#5.1 Structure|Structure]]
    - [[#5.2 Execution Example|Execution Example]]
    - [[#5.3 Example Output|Example Output]]
- [[#6. Results and Analysis|Results and Analysis]]
    - [[#6.1. Results|Results]]
	    - [[#6.1.1. Environment A|Environment A]]
	    - [[#6.1.2. Environment B|Environment B]]
	    - [[#6.1.3. Environment C|Environment C]]
    - [[#6.2 Analysis|Analysis]]
	    - [[#6.2.1. Environment A — Default Installation (Critical)| Environment A — Default Installation (Critical)]]
	    - [[#6.2.2. Environment B — Partially Hardened Installation (Weak)|Environment B — Partially Hardened Installation (Weak)]]
	    - [[#6.2.3. Environment C — Fully Hardened Installation (Hardened)|Environment C — Fully Hardened Installation (Hardened)]]
- [[#7. Environment configuration|Environment configuration]]
- [[#8. Conclusion|Conclusion]]
- [[#9. References|References]]
- [[#10. Annexes|Annexes]]

## 1. Introduction

### 1.1 Project Overview
This project aims to evaluate the **security configuration** of an Apache Tomcat application server by developing and running an **automated audit tool**.  
The tool analyzes configuration files and operational settings to verify compliance with recognized hardening standards.

The focus is exclusively on **configuration-level security** — not source code, application logic, or network-layer vulnerabilities.

### 1.2 Scope
This script was tested on Apache Tomcat v10.1.49
The audit covers:
- Configuration files and Tomcat runtime setup.
- Validation of server permissions and account privileges.
- Review of management interface restrictions and secure communication settings.
## 2. Objectives

The main objectives of the project are:
1. **Develop a Python-based script** that audits Apache Tomcat configurations.  
2. **Run the audit across multiple Tomcat environments** (default, partially hardened, fully hardened).  
3. **Generate structured results** summarizing compliance for each security control.  
4. **Compute an overall compliance score** to assess the server’s security posture.  

| Score | Level | Description |
|--------|--------|-------------|
| 1 / 4 | **Critical** | Major weaknesses; insecure configuration. |
| 2 / 4 | **Weak** | Some hardening present; still vulnerable. |
| 3 / 4 | **Moderate** | Several controls implemented; improvement needed. |
| 4 / 4 | **Hardened** | Fully compliant and properly secured configuration. |

## 3. Methodology
### 3.1 Audit Process Overview
The audit follows a four-step process defined during the project:
#### **Step 1 — Script Design and Development**
- Design a modular, extensible Python script that performs automated configuration checks.
- Implement read-only logic to prevent any modification to Tomcat files.
#### **Step 2 — Execution on Multiple Configurations**
- Test the script against **3 Tomcat environments**, representing different levels of security:
  - A default installation,
  - A partially hardened configuration,
  - A fully hardened configuration,
#### **Step 3 — Results Collection and Analysis**
- Record script outputs for each environment.
- Compare compliance levels and identify common misconfigurations.
#### **Step 4 — Reporting and Scoring**
- Summarize all verification points in a final report.
- Assign a **global compliance score (1–4)** based on the number of compliant checks.
- Provide recommendations for remediation.

## 4. Security Checks Overview
The audit script is modular: each verification corresponds to a separate function within the code.  
Every check includes:
- **Purpose** – What configuration or behavior is verified.
- **Implementation Summary** – How the script checks it.

### 4.0 Configuration Used by the Audit Script
All checks performed by the script rely on a central configuration dictionary named `CONFIG`.  
This dictionary defines:
- **The Tomcat installation path**  
	`TOMCAT_BASE = "/opt/tomcat10"`
- **The location of core configuration files**, such as:
	`server.xml`    
    `web.xml`    
    `tomcat-users.xml`    
    manager and host-manager `context.xml`    
- **The expected service account**  
    `SERVICE_ACCOUNT = "tomcat"`
- **The expected allowed/denied CIDR ranges** for management interfaces  
    (from `REMOTE_CIDR`)
- **The output file path** where results are saved.

Example from the script:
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

Throughout this report, the placeholder **`<service_account>`** refers to:
	➡️ the username defined by
```python
SERVICE_ACCOUNT = "tomcat"
```
### 4.1. Tomcat process owner

#### Purpose
This check ensures that Apache Tomcat does **not run under the root (administrator) account** and that it run under the `<service_account>`.  
Running the Tomcat service as root exposes the entire operating system to risk in case of exploitation or misconfiguration.

#### Implementation Summary
The audit script uses a **read-only system command** to check which user owns the Tomcat process:

```bash
ps aux | grep '/opt/tomcat10'
```
 
**COMPLIANT**: The tomcat process runs under the `<service account>`
**NON-COMPLIANT**: The tomcat process runs under an other user.
**ERROR**: Tomcat is not running.
### 4.2. Tomcat installation directory owner

#### Purpose
Ensure that all files inside `/opt/tomcat10` are owned by the Tomcat service account.
#### Implementation Summary
The audit script verifies directory ownership using a **read-only command** such as:

```bash
find /opt/tomcat10 ! -user tomcat -exec ls -ld {} \;
```

If all files and directories within the Tomcat installation are owned by the `<service_account>` user and group, the check is marked **COMPLIANT**.  
If the service account does not exist, the script returns **ERROR**
If ownership remains assigned to `root`, it is marked **NON-COMPLIANT**.

### 4.3. Security of the dedicated service account

This check ensures that the Tomcat service account is properly configured as a **non-interactive system account**, and cannot be used for normal logins.  
This prevents attackers or administrators from accidentally using the Tomcat account as a standard user
#### Purpose
Ensure that the detected Tomcat service account cannot be used for interactive login.

The program will be considering the **user owning the Tomcat** process found in step 4.1 is the **service account**.
#### Implementation Summary
The script extracts the user’s shell directly from `/etc/passwd`:

```bash
grep <service_account> /etc/passwd
```

The last field (`/bin/false`) indicates that the account **cannot log in interactively**, and the home directory (`/opt/tomcat`) points to the Tomcat installation directory.

If the Tomcat account uses `/bin/false` or `/usr/sbin/nologin` as its shell, the check is **COMPLIANT**.  

If it has a valid login shell (e.g., `/bin/bash`), the check is **NON-COMPLIANT**.

If the service account does not exist, the check is **ERROR**.

### 4.4. Tomcat Folder Permissions: 
#### Purpose

Verify that sensitive directories (`conf`, `logs`, `temp`, `bin`, `webapps`) are owned by the service account and protected according to CIS guidance.

This user has been defined in the configuration variable as:
`"SERVICE_ACCOUNT": "tomcat"`, to modify the name of the account, one must modify the variable.
##### 1. Conf
This check verifies that Tomcat’s configuration files in `/opt/tomcat10/conf/` are properly protected.  
These files often contain sensitive information such as passwords and SSL keys.

According to the **CIS Apache Tomcat 10 Benchmark: 4.3 Restrict access to Tomcat configuration directory**
	The Tomcat conf directory contains Tomcat configuration files. It is recommended that the ownership of this directory be tomcat_admin:tomcat. It is also recommended that the permissions on this directory deny read, write, and execute for the world (o-rwx) and deny write access to the group (g-w).
##### 2. logs 
According to the **CIS Apache Tomcat 10 Benchmark: 4.4 Restrict access to Tomcat logs directory**
	It is recommended that the ownership of this directory be tomcat_admin:tomcat. It is also recommended that the permissions on this directory deny read, write, and execute for the world (o-rwx).
##### 3. temp
According to the **CIS Apache Tomcat 10 Benchmark: 4.5 Restrict access to Tomcat temp directory**
	It is recommended that the ownership of this directory be tomcat_admin:tomcat. It is also recommended that the permissions on this directory deny read, write, and execute for the world (o-rwx).
##### 4. bin 
According to the **CIS Apache Tomcat 10 Benchmark: 4.6 Restrict access to Tomcat bin directory**
	It is also recommended that the permission on this directory deny read, write, and execute for the world (o-rwx) and deny write access to the group (g-w).

##### 5. web application
According to the **CIS Apache Tomcat 10 Benchmark: 4.7 Restrict access to Tomcat web application directory**
	It is also recommended that the permission on this directory deny read, write, and execute for the world (o-rwx) and deny write access to the group (g-w).

#### Implementation Summary

The audit script checks ownership and permissions under `/opt/tomcat10/conf/` using:
```bash
find /opt/tomcat10/conf -maxdepth 0 \( -perm /o+rwx,g=w -o ! -user <service_account> -o ! -group tomcat \) -ls
```

The audit script checks ownership and permissions under `/opt/tomcat10/logs/` using:
```bash
find /opt/tomcat10/logs -maxdepth 0 \( -perm /o+rwx -o ! -user <service_account> -o ! -group tomcat \) -ls
```

The audit script checks ownership and permissions under `/opt/tomcat10/temp/` using:
```bash
find /opt/tomcat10/temp -maxdepth 0 \( -perm /o+rwx -o ! -user <service_account> -o ! -group tomcat \) -ls
```

The audit script checks ownership and permissions under `/opt/tomcat10/bin/` using:
```bash
find /opt/tomcat10/bin -maxdepth 0 \(  -perm /o+rwx,g=w -o ! -user <service_account> -o ! -group tomcat \) -ls
```

The audit script checks ownership and permissions under `/opt/tomcat10/webapps/` using:
```bash
find /opt/tomcat10/webapps -maxdepth 0 \(  -perm /o+rwx,g=w -o ! -user <service_account> -o ! -group tomcat \) -ls
```

*The above commands should not produce any output.*

If the folders are owned by `<service_account>` and all of the above permission check are valid, the result is **COMPLIANT**.  

If some permission check pass, but not all, the result is **PARTIAL**.

If no permission check is valid, it is **NON-COMPLIANT**.

If the service account does not exist, it is **ERROR**.

### 4.5. Default Web Application : Docs, example
#### Purpose

By default, Apache Tomcat installations include several **sample web applications** and **documentation directories**, such as:

- `docs` – contains Tomcat documentation already available online.  
- `examples` – provides demonstration servlets and JSPs that should never be exposed in production.    

These components are **not required** for normal operation and **increase the attack surface** by exposing example code, server version details, and potential vulnerabilities.  
According to the **CIS Apache Tomcat 10 Benchmark (1.1 Remove extraneous files and directories)**, these extraneous files must be removed.

#### Implementation Summary
The audit script performs a simple directory listing of the Tomcat `webapps/` directory and checks whether any of the default sample applications are still present.

```bash
ls /opt/tomcat10/webapps/
```

If one or more of the following directories exist — `docs`, `examples` the check is marked **NON-COMPLIANT**.  
If none of these are present, it is marked **COMPLIANT**.

Code logic:
```python
webapps = run_bash_command("ls /opt/tomcat10/webapps").split("\n")
extraneous = []
for app in ["docs", "examples"]:
    if app in webapps:
        extraneous.append(app)
```

### 4.6. Information Leak Prevention
#### Purpose
This check verifies that **Tomcat does not disclose internal information** such as version numbers, error stack traces, or detailed server messages.  
Information disclosure can assist attackers in identifying vulnerabilities, so limiting these leaks is a key step in hardening a Tomcat installation.

According to the **Apache Tomcat Security Considerations** documentation, and similar recommendations in the **CIS Apache Tomcat 10 Benchmark**, it is essential to:
- Disable detailed error messages.
- Hide the Tomcat version and internal server information.
- Suppress the HTTP `Server` response header.
These configurations help ensure that clients and potential attackers cannot learn about the Tomcat version, underlying JVM, or configuration details.
#### Implementation Summary
Tomcat’s `ErrorReportValve` is responsible for generating default error pages (e.g., 404, 500).  
To prevent these pages from revealing internal details, the following attributes must be used:

```xml
<Valve className="org.apache.catalina.valves.ErrorReportValve"
       showReport="false"
       showServerInfo="false"/>
```

Connector `server` Attribute
Each HTTP `<Connector>` should use the `server` attribute to control what value is shown in the HTTP `Server` response header.  
By default, Tomcat may display something like `Apache-Coyote/1.1`.  
To prevent this disclosure, the attribute must be set as follows:

```xml
<Connector port="8080" protocol="HTTP/1.1"
           connectionTimeout="20000"
           redirectPort="8443"
           server=""
           maxParameterCount="1000" />
```

The audit script parses `server.xml` and verifies that:
1. The **ErrorReportValve** is configured to hide both detailed error reports and server information.
2. The **Connector** element uses an empty `server=""` attribute to suppress the HTTP `Server` header.
#### Code Logic
The script performs two checks:
- It locates the `<Valve>` element with `className="org.apache.catalina.valves.ErrorReportValve"` and verifies that both `showReport` and `showServerInfo` are set to `"false"`.
- It checks all `<Connector>` elements to confirm that the `server` attribute is **empty or not defined**, meaning Tomcat does not reveal its name or version in HTTP headers.

Code excerpt:
```python
for valve in valves:
    if valve.get("showReport") == "false" and valve.get("showServerInfo") == "false":
        compliant = True

for conn in connectors:
    if conn.get("server", "").strip() == "":
        server_blank = True
```

#### Compliance Criteria
If both the `ErrorReportValve` is configured correctly and the `server` attribute is empty, the result is **COMPLIANT**.

If only one of these settings is configured correctly, the result is **PARTIAL**.

If neither condition is met, or if the Valve is missing, the result is **NON-COMPLIANT**.

### 4.7. Shutdown Port

**Purpose**  
Ensure the Tomcat shutdown port is not network-exposed. A shutdown port left enabled and bound to all interfaces (default) allows remote actors who can reach the port to stop Tomcat.

**Implementation summary**  
The script inspects the `<Server>` element in `server.xml` and verify the value of `port=`. 

The check is **COMPLIANT** if the port is disabled (`port="-1"`).
Otherwise it is **NON-COMPLIANT**.
### 4.8. Management Interface Restriction
#### Purpose
If `manager` is present, ensure access is restricted to trusted IPs and authenticated users.
#### Implementation Summary

The script parses `context.xml` under each manager app in `/opt/tomcat10/webapps/manager/META-INF/` and verifies that the values of allowed and denied IPs are as specified in the script.

```xml
<Valve className="org.apache.catalina.valves.RemoteCIDRValve"  
       allow="127.0.0.1,192.168.1.0/24"       
       deny="" />
```

The user can modify the following values in the script;
```python
REMOTE_CIDR = {  
    "ALLOW": "127.0.0.1,192.168.1.0/24",  
    "DENY": "",  
}
```

The check is **COMPLIANT** if the value of `allow` and `deny` is the same as defined above.
Otherwise it is **NON-COMPLIANT**.

### 4.9. Host Manager Interface Restriction
#### Purpose
If `host-manager` is present, ensure access is restricted to trusted IPs and authenticated users.
#### Implementation Summary

The script parses `context.xml` under each manager app in `/opt/tomcat10/webapps/host-manager/META-INF/` and verifies that the values of allowed and denied IPs are as specified in the script.

```xml
<Valve className="org.apache.catalina.valves.RemoteCIDRValve"  
       allow="127.0.0.1,192.168.1.0/24"       
       deny="" />
```

The user can modify the following values in the script;
```python
REMOTE_CIDR = {  
    "ALLOW": "127.0.0.1,192.168.1.0/24",  
    "DENY": "",  
}
```

The check is **COMPLIANT** if the value of `allow` and `deny` is the same as defined above.
Otherwise it is **NON-COMPLIANT**.

### 4.10. TLS/HTTPS Enabled

####  Purpose

This check verifies whether Tomcat is configured to support **encrypted HTTPS communication**, which is essential to protect credentials, cookies, and sensitive information transmitted by clients.

Tomcat requires an HTTPS `<Connector>` with the attribute:

`SSLEnabled="true"`. Without HTTPS, all traffic is sent in clear text.
#### Implementation Summary
The script parses `server.xml` and inspects each `<Connector>`:
```python
for connector in root.findall(".//Connector"):
    if connector.get("SSLEnabled") == "true":
        return("TLS/HTTPS enabled", "COMPLIANT", "")
```

If HTTPS connector is found with `SSLEnabled="true"`, the test is **COMPLIANT**.
Otherwise, the test is **NON-COMPLIANT**.
### 4.11. HTTPS Redirection
#### Purpose

This check verifies whether **HTTP traffic is forcibly redirected to HTTPS**, preventing users from accidentally accessing the site over an unencrypted connection.
This mechanism prevents downgrade attacks and enforces secure transport.

#### Implementation Summary

The script performs a lightweight HTTP request: `curl -I http://127.0.0.1:8080`
It evaluates the returned HTTP status code:
- **302 Found** → redirection detected
- **200 OK** → HTTP page still available
- **404** → unclear state (page missing, but redirection not configured)

If HTTP responds with `302` and a redirect target , the test is **COMPLIANT**.
If HTTP page loads normally or returns `404` without redirect, the test is **NON-COMPLIANT**.

### 4.12. TLS Protocol Version
#### Purpose
Ensures that Tomcat negotiates a **modern and secure TLS protocol version** (TLS 1.2 or 1.3). Weak versions such as TLS 1.0/1.1 are deprecated and vulnerable.
#### Implementation Summary
The script uses OpenSSL to test the negotiated protocol:
```bash
openssl s_client -connect localhost:8443
```

If the negotiated version is **TLS 1.2** or **TLS 1.3**, the test is **COMPLIANT**.
Otherwise, the test is **NON-COMPLIANT**.

### 4.13. Encrypted password in tomcat-users.xml

#### Purpose
Verify that the passwords found in the local user databased in `/opt/tomcat/conf/tomcat-users.xml` are encrypted.
#### Implementation Summary

The script verifies that tomcat supports hashed password in `/opt/tomcat/conf/server.xml`.

```xml
<CredentialHandler
	className="org.apache.catalina.realm.MessageDigestCredentialHandler"
	algorithm="SHA-256" />
```

The the script verify whether the password in `/opt/tomcat/conf/tomcat-users.xml` are plaintext.

```python
password="5d56e72f51f7ec5a0bd724e026fa2856ce7f8821358c0f854b33e18bf2078
0960$1$5979cdb240050fbb72ad6ed1f69ac8d161634ea91e3ff52e83176fb44fc1562f
"
```

The check is **COMPLIANT** if the `CredentialHandler` is the same as defined above **and** if all passwords are not plaintext in `tomcat-users.xml`
Otherwise it is **NON-COMPLIANT**.

### 4.14. Dedicated Administrative User and Role Definition

#### Purpose

Ensure that the OS-level service account (`tomcat`) is not reused as an application-level administrative user inside `tomcat-users.xml`.  
Using the same account for system ownership and application authentication violates the principle of separation of duties and increases the blast radius in case of compromise.
#### Implementation Summary

The audit script parses the `tomcat-users.xml` file verifies:

 The defined Tomcat **service account** does **not** appear as a `<user>` in the user database.
```python
SERVICE_ACCOUNT = "tomcat"
```

At least **one administrative user** exists with one of the management roles:
* `manager-gui` or `admin-gui`

If the service account isn't used in the application and there is one defined administrative user, the test is **COMPLIANT**
If the OS-level service account is used as a Tomcat application user and no administrative user is defined, the test is **NON-COMPLIANT**

* **ERROR**
  * `tomcat-users.xml` is missing or invalid


## 5. Script Description

### 5.1 Structure
The audit script (`tomcat_audit.py`) is designed as a **single file** with clearly separated sections:

1. Global Configuration Section
2. Utility Functions (XML parsing, Bash execution)
3. Security Check Functions
4. Core Execution and Scoring Logic
5. Command-Line Interface (help, output options)
### 5.2 Execution Example
```bash
Usage:
    python3 tomcat_audit.py [options]

Options:
    -h, --help          Show help message
Example:
    python3 tomcat_audit.py
```

5.3 Example Output
```bash
=== Apache Tomcat Configuration Audit ===
[CHECK] Process owner configuration ............... COMPLIANT
[CHECK] Files owner configuration ................. NON-COMPLIANT
[CHECK] Service User Security ..................... COMPLIANT
...

🔒 Compliance Score: 2.5/4 (Moderate)
Results saved to results/audit_report.txt
```

## 6. Results and Analysis 

| Environment | Description                                | Expected Security Level |
| ----------- | ------------------------------------------ | ----------------------- |
| **A**       | Default Tomcat installation (runs as root) | Critical                |
| **B**       | Partially Hardened Tomcat Installation     | Weak/Moderate           |
| **C**       | Hardened Tomcat installation               | Hardened                |
Each environment will be tested with the same script, and results will be compared to illustrate improvement after applying hardening measures.
The full configuration of all environment is available at [[#7. Environment configuration]].

### 6.1. Results
Additional evidences are present in the Appendix, they include proof of hardening of Environment A, B and C.

**Summary Table of Security Checks Across Environments**

| ID       | Security Check                                      | Description                                  | Env A      | Env B | Env C |
| -------- | --------------------------------------------------- | -------------------------------------------- | ---------- | ----- | ----- |
| **4.1**  | Process owner                                       | Tomcat runs under non-root dedicated account | ✗          | ✓     | ✓     |
| **4.2**  | Installation directory ownership                    | All files owned by service account           | ⚠️ (Error) | ✓     | ✓     |
| **4.3**  | Service account security                            | Non-interactive shell                        | ⚠️ (Error) | ✓     | ✓     |
| **4.4**  | Folder permissions (conf, logs, temp, bin, webapps) | CIS-compliant permissions and ownership      | ⚠️ (Error) | ✓     | ✓     |
| **4.5**  | Default sample apps removed                         | docs / examples deleted                      | ✗          | ✓     | ✓     |
| **4.6**  | Information leak prevention                         | ErrorReportValve + server="" header          | ✗          | ✗     | ✓     |
| **4.7**  | Shutdown port disabled                              | `port="-1"`                                  | ✗          | ✗     | ✓     |
| **4.8**  | Manager access restriction                          | RemoteCIDRValve values match expected        | ✗          | ✗     | ✓     |
| **4.9**  | Host-manager access restriction                     | RemoteCIDRValve values match expected        | ✗          | ✗     | ✓     |
| **4.10** | TLS/HTTPS enabled                                   | SSLEnabled="true" connector present          | ✗          | ✗     | ✓     |
| **4.11** | HTTPS redirection                                   | HTTP → HTTPS redirect configured             | ✗          | ✗     | ✓     |
| **4.12** | TLS protocol version                                | TLS ≥1.2 negotiated                          | ✗          | ✗     | ✓     |
| **4.13** | Password encryption                                 | CredentialHandler + hashed passwords         | ✗          | ✗     | ✓     |
| **4.14** | Admin user configuration                            | Dedicated admin user + service acct not used | ✗          | ✓     | ✓     |
#### 6.1.1. Environment A
On the following figure, the result of the script is clearly visible: **Critical**.

![[Pasted image 20251115175243.png]]

Let's analyze the `audit_report.txt` and see what are the non-compliance or error.
```bash

cat results/audit_report.txt 
=== Apache Tomcat Configuration Audit ===

[CHECK] Process owner configuration              NON-COMPLIANT
    -> The Tomcat process is owned by root

[CHECK] Files owner configuration                ERROR
    -> Service account 'tomcat' does not exist on this system.

[CHECK] Service User Security                    ERROR
    -> Service account 'tomcat' does not exist on this system.

[CHECK] Tomcat Folder Permissions                ERROR
    -> Service account 'tomcat' does not exist on this system.

[CHECK] Extraneous Web Applications              NON-COMPLIANT
    -> The following extraneous applications are still present:
  - docs
  - examples
These should be removed.

[CHECK] Information Leak Prevention              NON-COMPLIANT
    -> ErrorReportValve not configured (missing in server.xml).

[CHECK] Shutdown port configuration              NON-COMPLIANT
    -> Found shutdown port 8005 (should be -1).

[CHECK] Manager Access Restriction               NON-COMPLIANT
    -> Access control differs from expected. Found allow='127.0.0.0/8,::1/128', deny=''.

[CHECK] Host-Manager Access Restriction          NON-COMPLIANT
    -> Access control differs from expected. Found allow='127.0.0.0/8,::1/128', deny=''.

[CHECK] TLS/HTTPS enabled                        NON-COMPLIANT
    -> No SSLEnabled connector found.

[CHECK] HTTPS Redirection enabled                NON-COMPLIANT
    -> The http page is available.

[CHECK] TLS Protocol Version                     NON-COMPLIANT
    -> Could not determine protocol version. Ensure Tomcat is running and port 8443 is open.

[CHECK] Encrypted password configuration         NON-COMPLIANT
    -> No CredentialHandler configured in server.xml.

[CHECK] Dedicated Admin User                     NON-COMPLIANT
    -> No administrative user (manager-gui role) is defined.

Overall Compliance Score: 0.0/4 (Critical)
```
#### 6.1.2. Environment B:
This environment was configured as described at [[#7. Environment configuration]].
The following figures shows that while some improvement were made, the overall security is still not good.

![[Pasted image 20251116125305.png]]

```bash
cat results/audit_report.txt
=== Apache Tomcat Configuration Audit ===


[CHECK] Process owner configuration              COMPLIANT
    -> The Tomcat process is owned by tomcat

[CHECK] Files owner configuration                COMPLIANT
    -> All installation files in /opt/tomcat10 are owned by 

[CHECK] Service User Security                    COMPLIANT
    -> The service account 'tomcat' is correctly non-interactive (/bin/false).

[CHECK] Tomcat Folder Permissions                COMPLIANT
    -> The conf directory is properly protected.
    -> The logs directory is properly protected.
    -> The temp directory is properly protected.
    -> The bin directory is properly protected.
    -> The webapps directory is properly protected.

[CHECK] Extraneous Web Applications              COMPLIANT
    -> No extraneous applications detected (docs, examples).

[CHECK] Information Leak Prevention              NON-COMPLIANT
    -> ErrorReportValve not configured (missing in server.xml).

[CHECK] Shutdown port configuration              NON-COMPLIANT
    -> Found shutdown port 8005 (should be -1).

[CHECK] Manager Access Restriction               NON-COMPLIANT
    -> Access control differs from expected. Found allow='127.0.0.0/8,::1/128', deny=''.

[CHECK] Host-Manager Access Restriction          NON-COMPLIANT
    -> Access control differs from expected. Found allow='127.0.0.0/8,::1/128', deny=''.

[CHECK] TLS/HTTPS enabled                        NON-COMPLIANT
    -> No SSLEnabled connector found.

[CHECK] HTTPS Redirection enabled                NON-COMPLIANT
    -> The http page is available.

[CHECK] TLS Protocol Version                     NON-COMPLIANT
    -> Could not determine protocol version. Ensure Tomcat is running and port 8443 is open.

[CHECK] Encrypted password configuration         NON-COMPLIANT
    -> No CredentialHandler configured in server.xml.

[CHECK] Dedicated Admin User                     COMPLIANT
    -> Dedicated admin user(s) found: admin

Overall Compliance Score: 1.71/4 (Weak)
```

#### 6.1.3. Environment C:

This environment was configured as described at [[#7. Environment configuration]].
The following figures shows that this environment security has been drastically improved.
![[Pasted image 20251116135714.png]]

```bash
cat results/audit_report.txt 
=== Apache Tomcat Configuration Audit ===

[CHECK] Process owner configuration              COMPLIANT
    -> The Tomcat process is owned by tomcat

[CHECK] Files owner configuration                COMPLIANT
    -> All installation files in /opt/tomcat10 are owned by 

[CHECK] Service User Security                    COMPLIANT
    -> The service account 'tomcat' is correctly non-interactive (/bin/false).

[CHECK] Tomcat Folder Permissions                COMPLIANT
    -> The conf directory is properly protected.
    -> The logs directory is properly protected.
    -> The temp directory is properly protected.
    -> The bin directory is properly protected.
    -> The webapps directory is properly protected.

[CHECK] Extraneous Web Applications              COMPLIANT
    -> No extraneous applications detected (docs, examples).

[CHECK] Information Leak Prevention              COMPLIANT
    -> Server header hidden, and ErrorReportValve does not expose reports or server info.

[CHECK] Shutdown port configuration              COMPLIANT

[CHECK] Manager Access Restriction               COMPLIANT
    -> Access restricted to 127.0.0.1,192.168.1.0/24.

[CHECK] Host-Manager Access Restriction          COMPLIANT
    -> Access restricted to 127.0.0.1,192.168.1.0/24.

[CHECK] TLS/HTTPS enabled                        COMPLIANT

[CHECK] HTTPS Redirection enabled                COMPLIANT
    -> The traffic is being redirected to https://127.0.0.1:8443/

[CHECK] TLS Protocol Version                     COMPLIANT
    -> Secure protocol negotiated: New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384

[CHECK] Encrypted password configuration         COMPLIANT
    -> CredentialHandler correctly configured and all passwords are hashed.

[CHECK] Dedicated Admin User                     COMPLIANT
    -> Dedicated admin user(s) found: admin

Overall Compliance Score: 4.0/4 (Hardened)
```
### 6.2 Analysis
The audit highlights the clear evolution from a default, insecure Tomcat deployment toward a fully hardened configuration.  
Comparing Environments A, B, and C provides a complete view of the incremental improvements applied during the project.
#### 6.2.1. Environment A — Default Installation (Critical)
The default Tomcat setup shows numerous critical vulnerabilities:
1. **Privilege violations**
    - Tomcat runs as `root`.
    - No dedicated service account exists.
    - File ownership and permissions cannot be validated.
2. **Unsafe default applications**
    - `docs` and `examples` remain deployed, exposing version details and sample servlets.
3. **Information disclosure**
    - Missing `ErrorReportValve`,
    - Default `server` HTTP header leaks Tomcat version.
4. **Unsecured management interfaces**
    - IP access rules not aligned with security policy.
    - No administrative user (manager-gui, admin-gui) defined.
5. **Weak authentication configuration**
    - No `CredentialHandler` in `server.xml`.
    - Passwords stored in plaintext.
6. **Insecure transport**
    - HTTPS not enabled.
    - No TLS protocol negotiation possible.
    - No HTTP→HTTPS redirection.
    - Shutdown port left open (`8005`).

**Conclusion:**  
This setup is highly vulnerable, offering attackers multiple paths to escalate privileges, obtain system-level access, or compromise the server.

---

#### 6.2.2. Environment B — Partially Hardened Installation (Weak)
Environment B introduces significant improvements:

- Dedicated non-interactive `tomcat` service account
- Proper ownership and folder permissions
- Removal of default applications
- Valid administrative users in `tomcat-users.xml`

However, several major controls remain non-compliant:

- No HTTPS connector
- No redirection to HTTPS
- No TLS negotiation
- Missing `ErrorReportValve`
- Shutdown port still enabled
- IP access rules still not aligned with the script’s REMOTE_CIDR requirement
- No `CredentialHandler` configured, passwords stored in plaintext

**Conclusion:**  
Although basic hardening is present, confidentiality and integrity are still at risk due to missing TLS and information-leak protections.

---
#### 6.2.3. Environment C — Fully Hardened Installation (Hardened)
Environment C addresses all remaining issues:
- HTTPS enabled with a valid certificate
- HTTP traffic forced to HTTPS
- TLS 1.3 negotiated successfully
- Secure error reporting and hidden server header
- Shutdown port disabled
- Correct RemoteCIDRValve restrictions
- Password hashing enabled and validated
- No extraneous apps
- All directories locked down correctly

**Conclusion:**  
The system enforces strong authentication, secure communication, correct privilege separation, and minimized attack surface.  
This environment meets the best practices.

## 7. Environment configuration
### 7.1. Environment A:

>[!info] Version used
Ubuntu 24.04.3 LTS
Release:	24.04

#### 1. Download and extract Tomcat
```bash
sudo wget https://dlcdn.apache.org/tomcat/tomcat-10/v10.1.49/bin/apache-tomcat-10.1.49.tar.gz
sudo tar xzf apache-tomcat-10.1.49.tar.gz
sudo mv apache-tomcat-10.1.49 /opt/tomcat10
```

#### 2. Add website
```bash
sudo mkdir -p /opt/tomcat10/webapps/myweb
sudo touch /opt/tomcat10/webapps/myweb/index.html
# Add the following line in index.html <h1>Hello from Tomcat 10.1!</h1> 
```

#### 4. Install Java 
Java was not installed by default on this ubuntu version.
```bash
sudo apt install default-jdk
# verify this is not empty
readlink -f /usr/bin/java
```

#### 4. Start Tomcat
```bash
sudo /opt/tomcat10/bin/startup.sh
```

#### 5. Open Webpage
Browse the following url  `http://localhost:8080/myweb`. 
You should see this:
![[Pasted image 20251115144543.png]]
### 7.2. Environment B:
>[!info] Version used
Ubuntu 24.04.3 LTS
Release:	24.04

Continuing from Environment A.
#### 2. Tomcat user
``` bash
sudo useradd -m -U -d /opt/tomcat10 -s /bin/false tomcat
sudo chown -R tomcat: /opt/tomcat10
```
#### 3. Manager roles
Dedicated users were added in `/opt/tomcat/conf/tomcat-users.xml`
```xml
<user username="admin" password="<>" roles="manager-gui"/>
<user username="robot" password="<>" roles="manager-script"/>
```
#### 4. hardened
The following Bash commands have been executed to harden the Apache Tomcat directories.  

```bash
sudo chown  tomcat:tomcat /opt/tomcat10
sudo chmod  g-w,o-rwx /opt/tomcat10/conf
sudo chmod  o-rwx /opt/tomcat10/logs
sudo chmod  o-rwx /opt/tomcat10/temp
sudo chmod g-w,o-rwx /opt/tomcat10/bin
sudo chmod g-w,o-rwx /opt/tomcat10/webapps
```

The default web application `docs` and `example` were deleted. 
```bash
sudo -u tomcat rm -rf /opt/tomcat10/webapps/docs
sudo -u tomcat rm -rf /opt/tomcat10/webapps/examples
```
### 7.3. Environment C:
Continuing from environment B.

#### Hardening server.xml

```bash
sudo -u tomcat /opt/tomcat10/conf/server.xml
```

The following file /opt/tomcat10/conf/server.xml must be hardened as follow:
```xml

<Server port="-1" shutdown="SHUTDOWN">
[...]
<Host> [...]
<Valve className="org.apache.catalina.valves.ErrorReportValve"
           showReport="false"
           showServerInfo="false"/>
           
 </Host>          
```

#### Restriction on manager and host-manager

Restriction on the `manager` and `host-manager` were applied based on the allowed IP specified in the CONF.
`/opt/tomcat10/webapps/manager/META-INF/context.xml` and `/opt/tomcat10/webapps/host-manager/META-INF/context.xml`

```bash
sudo -u tomcat nano /opt/tomcat10/webapps/manager/META-INF/context.xml
sudo -u tomcat nano /opt/tomcat10/webapps/host-manager/META-INF/context.xml
```

```xml
<Valve className="org.apache.catalina.valves.RemoteCIDRValve"
allow="127.0.0.1,192.168.1.0/24"
deny="" />
```

#### TLS 

A self signed certificate was configured.
```bash
sudo keytool -genkeypair \
-alias tomcat \
-keyalg RSA \
-keysize 2048 \
-validity 365 \
-keystore keystore.jks

sudo chown tomcat:tomcat keystore.jks
sudo mv keystore.jks /opt/tomcat10/conf
```

Https was configured in the `/opt/tomcat10/conf/server.xml` file.

```bash
sudo -u tomcat nano /opt/tomcat10/conf/server.xml
```

The following Connector was added.
```xml
<Connector port="8443"
protocol="org.apache.coyote.http11.Http11NioProtocol"
maxThreads="150"
SSLEnabled="true">
<UpgradeProtocol className="org.apache.coyote.http2.Http2Protocol"
/>
<SSLHostConfig>
<Certificate certificateKeystoreFile="conf/keystore.jks"
certificateKeystorePassword="CHANGE ME"
type="RSA" />
</SSLHostConfig>
</Connector>
```

The website will now be accessible from this URL `https://localhost:8443/myweb/`.
#### Traffic redirection 

All traffic was redirected to https in `/opt/tomcat10/conf/web.xml`.

```bash
sudo -u tomcat nano /opt/tomcat10/conf/web.xml
```

```xml
	<security-constraint>
		<web-resource-collection>
		<web-resource-name>everything</web-resource-name>
		<url-pattern>/*</url-pattern>
		</web-resource-collection>
		<user-data-constraint>
		<transport-guarantee>CONFIDENTIAL</transport-guarantee>
		</user-data-constraint>
	</security-constraint>
```

#### Encrypted password 

Password were encrypted in `/opt/tomcat10/conf/tomcat-users.xml`.
Firstly encryption was allowed in `/opt/tomcat10/conf/server.xml`.
```bash
sudo -u tomcat nano /opt/tomcat10/conf/server.xml
```

```xml
<Realm className="org.apache.catalina.realm.LockOutRealm">
	<Realm className="org.apache.catalina.realm.UserDatabaseRealm"
	resourceName="UserDatabase">
		<CredentialHandler
		className="org.apache.catalina.realm.MessageDigestCredentialHandler"
		algorithm="SHA-256" />
	</Realm>
</Realm>
```

Then digest were created using the following command
```bash
sudo -u tomcat /opt/tomcat10/bin/digest.sh -a SHA-256 -h org.apache.catalina.realm.MessageDigestCredentialHandler changeme
```

Plaintext password were replaced in `/opt/tomcat/conf/tomcat-users.xml`

```bash
sudo -u tomcat nano /opt/tomcat/conf/tomcat-users.xml
```

---
## 8. Conclusion

This project successfully developed and validated an automated security audit tool for Apache Tomcat 10 configurations. The Python-based script implements 14 security checks aligned with this class recommendations and CIS benchmark, providing quantifiable assessment through a 1-4 compliance scoring system.
### Key Results

Testing across three environments demonstrated clear security progression:
- **Environment A (Default)**: 0.0/4 - Critical vulnerabilities including root process ownership, plaintext passwords, disabled TLS, and exposed management interfaces
- **Environment B (Partial)**: 1.71/4 - Basic hardening applied but lacking transport security and strong authentication
- **Environment C (Hardened)**: 4.0/4 - Full compliance with all security controls properly implemented

The audit revealed that default Tomcat installations are fundamentally insecure and require systematic hardening before production deployment. The progression from critical to hardened status validates that comprehensive security is achievable through methodical application of best practices.
### Practical Value
The automated audit tool provides organizations with:
- **Immediate risk visibility** through standardized security checks
- **Repeatable compliance validation** without configuration modification
- **Quantifiable metrics** for security posture assessment
- **Evidence-based remediation guidance** aligned with industry standards

### Limitations
The tool focuses exclusively on configuration security and does not assess application-layer vulnerabilities, runtime behavior, or network-level controls. It represents point-in-time analysis and is designed for single-host deployments.

### Recommendations
One should integrate this audit approach into deployment pipelines, establish minimum compliance thresholds (e.g., 3.0/4 for production), and schedule regular audits to detect configuration drift. The methodology should be combined with complementary security testing tools for comprehensive risk management.

This project demonstrates that security configuration is measurable, improvable, and maintainable through automation, providing a foundation for organizations to achieve and maintain secure Apache Tomcat deployments.


## 9. References

- **Apache Tomcat Security Documentation** – [https://tomcat.apache.org/](https://tomcat.apache.org/)
- **CIS Apache Tomcat Benchmark**
- _Middleware and Application Server Security_ (course material)


---
## 10. Annexes
#### Environment A:
**Error page**
![[Pasted image 20251116150346.png]]

**No https access**
![[Pasted image 20251116150437.png]]

**Extraneous sites**
![[Pasted image 20251116150533.png]] ![[Pasted image 20251116150545.png]]
#### Environment B:
**Extraneous sites**
![[Pasted image 20251116150717.png]]

**Credential validation for Manager**
![[Pasted image 20251116150008.png]]

#### Environment C:
**Error page**
![[Pasted image 20251116145936.png]]

**Certificate + url**
![[Pasted image 20251116150057.png]] ![[Pasted image 20251116150114.png]]

