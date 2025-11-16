#!/usr/bin/env python3

# Apache Tomcat Configuration Audit Script
# ----------------------------------------
# Author: Romane Devezeaux de Lavergne
# Date: 2025
#


import argparse
import os
import xml.etree.ElementTree as ET
import subprocess
import sys

# =============================
# Global Configuration Section
# =============================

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
REMOTE_CIDR = {
    "ALLOW": "127.0.0.1,192.168.1.0/24",
    "DENY": "",
}

# =============================
# Utility Functions
# =============================

def show_help():
    print(f"""
Apache Tomcat Configuration Audit Script
----------------------------------------
Author: Romane Devezeaux de Lavergne

DESCRIPTION
    This script audits an Apache Tomcat installation against common
    security and configuration best practices according to the 
    Securing Middleware and Application Servers course guidelines.

    It operates in READ-ONLY mode and does not modify any files.
    Results are displayed in the terminal and saved in a report file.

CONFIGURATION
    Before running, you can adjust key parameters in the script:

    - TOMCAT_BASE: Path to your Tomcat installation (default: /opt/tomcat10)
    - SERVICE_ACCOUNT: Name of the service account (default: tomcat)
    - RESULT_FILE: Output file for audit results
    - REMOTE_CIDR: Define IP addresses or networks allowed to access
      the Tomcat Manager and Host-Manager applications.

      Example:
          REMOTE_CIDR = {{
              "ALLOW": "127.0.0.1,192.168.1.0/24",
              "DENY": ""
          }}

    This configuration is checked against the following XML Valve:

      <Valve className="org.apache.catalina.valves.RemoteCIDRValve"
             allow="127.0.0.1,192.168.1.0/24"
             deny="" />

USAGE
    python3 tomcat_audit.py [options]

OPTIONS
    -h, --help          Show this help page and exit

EXAMPLES
    Run the audit using default configuration:
        python3 tomcat_audit.py

OUTPUT
    The script displays a summary like:
        [CHECK] TLS/HTTPS enabled ....................... COMPLIANT
        [CHECK] Manager access restriction .............. NON-COMPLIANT

    At the end, it calculates an overall compliance score (1–4):
        🔒 Compliance Score: 3.5/4 (Moderate)

NOTES
    - Must be run on a system with Tomcat installed.
    - Must be run with sudo.
    - Only configuration files are analyzed.
""")
    sys.exit(0)

def run_bash_command(cmd):
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        return result.stdout.strip()
    except Exception as e:
        return f"ERROR: {e}"


def parse_xml(path):
    try:
        tree = ET.parse(path)
        return tree.getroot()
    except FileNotFoundError:
        return None
    except ET.ParseError:
        return None

def service_account_exists():
    user = CONFIG["SERVICE_ACCOUNT"]
    try:
        result = run_bash_command(f"id -u {user}")
        return result.isdigit()
    except:
        return False

# =============================
# Security Check Functions
# =============================

def check_dedicated_admin_user():
    users_root = parse_xml(CONFIG["USERS_XML"])
    if users_root is None:
        return ("Dedicated Admin User", "ERROR",
                "tomcat-users.xml not found or invalid.")

    service_account = CONFIG["SERVICE_ACCOUNT"]
    ns = {"t": "http://tomcat.apache.org/xml"}

    service_user_present = False
    admin_users = []

    for user in users_root.findall("t:user", ns):
        username = user.get("username", "")
        roles = user.get("roles", "")

        if username == service_account:
            service_user_present = True

        if "manager-gui" in roles or "admin-gui" in roles:
            admin_users.append(username)

    if service_user_present:
        return ("Dedicated Admin User", "NON-COMPLIANT",
                f"The OS service account '{service_account}' must NOT "
                "be used inside tomcat-users.xml.")

    if not admin_users:
        return ("Dedicated Admin User", "NON-COMPLIANT",
                "No administrative user (manager-gui/admin-gui role) is defined.")

    return ("Dedicated Admin User", "COMPLIANT",
            f"Dedicated admin user(s) found: {', '.join(admin_users)}")


def check_hashed_passwords():
    server_root = parse_xml(CONFIG["SERVER_XML"])
    users_root = parse_xml(CONFIG["USERS_XML"])
    if server_root is None:
        return ("Encrypted password configuration", "ERROR",
                "server.xml not found or invalid.")

    cred_handler = server_root.find(".//CredentialHandler")

    if cred_handler is None:
        return ("Encrypted password configuration", "NON-COMPLIANT",
                "No CredentialHandler configured in server.xml.")

    algo = cred_handler.get("algorithm", "").upper()
    class_name = cred_handler.get("className", "")
    expected_class = "org.apache.catalina.realm.MessageDigestCredentialHandler"
    expected_algo = "SHA-256"

    cred_ok = (class_name == expected_class and algo == expected_algo)

    if users_root is None:
        return ("Encrypted password configuration", "ERROR",
                "tomcat-users.xml not found or invalid.")
    plaintext_passwords = []
    hashed_passwords = True

    ns = {"t": "http://tomcat.apache.org/xml"}
    for user in users_root.findall("t:user", ns):
        pwd = user.get("password")
        if "$" not in pwd or len(pwd) < 20:
            plaintext_passwords.append(user.get("username", "<unknown>"))
            hashed_passwords = False
    if cred_ok and hashed_passwords:
        return ("Encrypted password configuration", "COMPLIANT",
                "CredentialHandler correctly configured and all passwords are hashed.")

    if not cred_ok and not hashed_passwords:
        return ("Encrypted password configuration", "NON-COMPLIANT",
                "CredentialHandler is missing or incorrect AND plaintext passwords found:\n"
                f" - Users: {', '.join(plaintext_passwords)}")

    if not cred_ok:
        return ("Encrypted password configuration", "NON-COMPLIANT",
                "CredentialHandler is not properly configured in server.xml.")

    if not hashed_passwords:
        return ("Encrypted password configuration", "NON-COMPLIANT",
                f"Plaintext passwords detected for users: {', '.join(plaintext_passwords)}")

def check_tls_protocol_version():
    cmd = "echo | openssl s_client -connect localhost:8443 2>/dev/null"
    output = run_bash_command(cmd)

    if not output:
        return ("TLS Protocol Version", "NON-COMPLIANT",
                "Could not determine the TLS version. Ensure Tomcat is running and HTTPS is enabled.")

    protocol_line = ""
    for line in output.splitlines():
        if line.strip().startswith("New, TLS"):
            protocol_line = line.strip()
            break

    if not protocol_line:
        return ("TLS Protocol Version", "NON-COMPLIANT",
                "TLS handshake completed but no protocol line found. This is unusual.")

    if "TLSv1.3" in protocol_line or "TLSv1.2" in protocol_line:
        return ("TLS Protocol Version", "COMPLIANT",
                f"Secure protocol negotiated: {protocol_line}")
    else:
        return ("TLS Protocol Version", "NON-COMPLIANT",
                f"Insecure or outdated protocol detected: {protocol_line}")


def check_tls_enabled():
    root = parse_xml(CONFIG["SERVER_XML"])
    if root is None:
        return("TLS/HTTPS enabled", "ERROR", "server.xml not found.")
    for connector in root.findall(".//Connector"):
        if connector.get("SSLEnabled") == "true":
            return("TLS/HTTPS enabled", "COMPLIANT", "")
    return("TLS/HTTPS enabled", "NON-COMPLIANT", "No SSLEnabled connector found.")

def check_https_redirection():
    status = run_bash_command("curl -I http://127.0.0.1:8080 2>/dev/null | head -n 1 | cut -d' ' -f2")
    if status == '302':
        location = run_bash_command("curl -I http://127.0.0.1:8080 2>/dev/null | grep Location | cut -d' ' -f2")
        return("HTTPS Redirection enabled", "COMPLIANT", f"The traffic is being redirected to {location}")
    if status == '404':
        return("HTTPS Redirection enabled", "NON-COMPLIANT", "The http page is not available, and no redirection was detected.")
    else:
        return("HTTPS Redirection enabled", "NON-COMPLIANT", "The http page is available.")


def check_manager_access_restriction():
    context_path = CONFIG.get("MANAGER_CONTEXT_XML", "")
    root = parse_xml(context_path)
    if root is None:
        return("Manager Access Restriction", "ERROR", f"{context_path} not found or invalid XML.")

    valve = root.find(".//Valve[@className='org.apache.catalina.valves.RemoteCIDRValve']")
    if valve is None:
        return("Manager Access Restriction", "NON-COMPLIANT",
                "No RemoteCIDRValve configured in manager context.xml.")

    allow = valve.get("allow", "")
    deny = valve.get("deny", "")

    if allow == REMOTE_CIDR["ALLOW"] and deny == REMOTE_CIDR["DENY"]:
        return("Manager Access Restriction", "COMPLIANT",
                f"Access restricted to {allow}.")
    else:
        return("Manager Access Restriction", "NON-COMPLIANT",
                f"Access control differs from expected. Found allow='{allow}', deny='{deny}'.")


def check_hostmanager_access_restriction():
    context_path = os.path.join(CONFIG["TOMCAT_BASE"], "webapps/host-manager/META-INF/context.xml")
    root = parse_xml(context_path)
    if root is None:
        return("Host-Manager Access Restriction", "ERROR", f"{context_path} not found or invalid XML.")

    valve = root.find(".//Valve[@className='org.apache.catalina.valves.RemoteCIDRValve']")
    if valve is None:
        return("Host-Manager Access Restriction", "NON-COMPLIANT",
                "No RemoteCIDRValve configured in host-manager context.xml.")

    allow = valve.get("allow", "")
    deny = valve.get("deny", "")

    if allow == REMOTE_CIDR["ALLOW"] and deny == REMOTE_CIDR["DENY"]:
        return("Host-Manager Access Restriction", "COMPLIANT",
                f"Access restricted to {allow}.")
    else:
        return("Host-Manager Access Restriction", "NON-COMPLIANT",
                f"Access control differs from expected. Found allow='{allow}', deny='{deny}'.")

def check_shutdown_port():
    root = parse_xml(CONFIG["SERVER_XML"])
    if root is None:
        return("Shutdown port configuration", "ERROR", "server.xml not found or invalid.")
    if root.get("shutdown"):
        port = root.get("port", "")
        if port == "-1":
            return("Shutdown port configuration", "COMPLIANT", "")
        return("Shutdown port configuration", "NON-COMPLIANT", f"Found shutdown port {port} (should be -1).")


def check_information_leaks():
    root = parse_xml(CONFIG["SERVER_XML"])
    if root is None:
        return("Information Leak Prevention", "ERROR", "server.xml not found or invalid.")

    connectors = root.findall(".//Connector")
    server_valid = True
    for conn in connectors:
        server_attr = conn.attrib.get("server", None)
        if server_attr is None or server_attr.strip() == "":
            continue
        else:
            server_valid = False

    valves = root.findall(".//Valve[@className='org.apache.catalina.valves.ErrorReportValve']")
    if not valves:
        return("Information Leak Prevention", "NON-COMPLIANT",
                "ErrorReportValve not configured (missing in server.xml).")

    show_report_secure = False
    show_info_secure = False

    for valve in valves:
        if valve.get("showReport", "").lower() == "false":
            show_report_secure = True
        if valve.get("showServerInfo", "").lower() == "false":
            show_info_secure = True

    if server_valid and show_report_secure and show_info_secure:
        status = "COMPLIANT"
        msg = "Server header hidden, and ErrorReportValve does not expose reports or server info."
    elif server_valid and (show_report_secure or show_info_secure):
        status = "PARTIAL"
        msg = "Server header hidden, but ErrorReportValve partially exposes information."
    elif not server_valid and (show_report_secure and show_info_secure):
        status = "PARTIAL"
        msg = "ErrorReportValve secured, but 'server' attribute still reveals Tomcat version."
    else:
        status = "NON-COMPLIANT"
        msg = "Server header or ErrorReportValve exposes Tomcat version or error details."

    return("Information Leak Prevention", status, msg)


def check_extraneous_webapps_removed():
    webapps_dir = os.path.join(CONFIG["TOMCAT_BASE"], "webapps")

    if not os.path.exists(webapps_dir):
        return("Extraneous Web Applications", "ERROR", f"Directory not found: {webapps_dir}")
    output = run_bash_command(f"ls {webapps_dir}")
    if not output:
        return("Extraneous Web Applications", "COMPLIANT", f"No applications found under {webapps_dir}")

    webapps = output.split("\n")
    extraneous = []
    for app in ["docs", "examples"]:
        if app in webapps:
            extraneous.append(app)

    if not extraneous:
        return("Extraneous Web Applications", "COMPLIANT",
                "No extraneous applications detected (docs, examples).")

    message = "The following extraneous applications are still present:\n"

    for app in extraneous:
        message += f"  - {app}\n"
    message += "These should be removed."

    return("Extraneous Web Applications", "NON-COMPLIANT", message)

def check_service_user_permissions():
    user = CONFIG["SERVICE_ACCOUNT"]

    if not service_account_exists():
        return ("Service User Security", "ERROR",
                f"Service account '{user}' does not exist on this system.")

    result = run_bash_command(f"grep {user} /etc/passwd")

    shell = result.strip().split(':')[-1]
    if "/bin/false" in shell or "nologin" in shell:
        return ("Service User Security", "COMPLIANT",
                f"The service account '{user}' is correctly non-interactive ({shell}).")
    else:
        return ("Service User Security", "NON-COMPLIANT",
                f"The service account '{user}' has an interactive shell ({shell}).")



def check_file_permissions():
    user = CONFIG["SERVICE_ACCOUNT"]

    if not service_account_exists():
        return ("Tomcat Folder Permissions", "ERROR",
                f"Service account '{user}' does not exist on this system.")
    tomcat_base = CONFIG["TOMCAT_BASE"]
    result = []
    messages = []

    checks = [
        ("conf", "-perm /o+rwx,g=w -o ! -user tomcat -o ! -group tomcat"),
        ("logs", "-perm /o+rwx -o ! -user tomcat -o ! -group tomcat"),
        ("temp", "-perm /o+rwx -o ! -user tomcat -o ! -group tomcat"),
        ("bin", "-perm /o+rwx,g=w -o ! -user tomcat -o ! -group tomcat"),
        ("webapps", "-perm /o+rwx,g=w -o ! -user tomcat -o ! -group tomcat"),
    ]

    for folder, perms in checks:
        cmd = f"find {tomcat_base}/{folder} -maxdepth 0 \\( {perms} \\) -ls"
        output = run_bash_command(cmd)

        if not output:
            messages.append(f"The {folder} directory is properly protected.")
            result.append(1)
        else:
            formatted_output = "\n".join(line for line in output.splitlines() if line.strip())
            messages.append(
                f"The {folder} directory is not properly protected:\n\t{formatted_output}"
            )
            result.append(0)

    total = sum(result)
    if messages:
        formatted_messages = [messages[0]]
        formatted_messages += [f"    -> {m}" for m in messages[1:]]
        final_message = "\n".join(formatted_messages)
    else:
        final_message = ""

    if total == len(checks):
        return("Tomcat Folder Permissions", "COMPLIANT", final_message)
    elif 1 <= total < len(checks):
        return("Tomcat Folder Permissions", "PARTIAL", final_message)
    else:
        return("Tomcat Folder Permissions", "NON-COMPLIANT", final_message)


def check_file_owner():
    if not service_account_exists():
        return ("Files owner configuration", "ERROR",
                f"Service account '{CONFIG["SERVICE_ACCOUNT"]}' does not exist on this system.")
    tomcat_base = CONFIG["TOMCAT_BASE"]

    cmd = f"find {tomcat_base} ! -user {CONFIG["SERVICE_ACCOUNT"]} -exec ls -l {{}} \\;"
    try:
        output = run_bash_command(cmd)
    except:
        return ("Files owner configuration", "ERROR", f"The Service account {CONFIG["SERVICE_ACCOUNT"]} does not exist.")

    if not output:
        return("Files owner configuration", "COMPLIANT", f"All installation files in {tomcat_base} are owned by ")

    detailed_msg = f"Some files are not owned by the {CONFIG["SERVICE_ACCOUNT"]} user:\n{output}"
    return("Files owner configuration", "NON-COMPLIANT", detailed_msg)

def check_process_owner():
    tomcat_base = CONFIG["TOMCAT_BASE"]
    cmd = f"ps aux | grep '{tomcat_base}' | grep -v grep | awk '{{print $1}}'"

    owner = run_bash_command(cmd)
    if not owner:
        return("Process owner configuration", "ERROR", "Tomcat process not found. To start the process, \nuse the command sudo -u tomcat /opt/tomcat10/bin/startup.sh")

    owner_user = owner.split("\n")[0]


    if owner_user != CONFIG["SERVICE_ACCOUNT"]:
        return("Process owner configuration", "NON-COMPLIANT", f"The Tomcat process is owned by {owner_user}")

    return("Process owner configuration", "COMPLIANT", f"The Tomcat process is owned by {owner_user}")

# =============================
# Core Logic
# =============================

def run_all_checks():
    checks = [
        check_process_owner,
        check_file_owner,
        check_service_user_permissions,
        check_file_permissions,
        check_extraneous_webapps_removed,
        check_information_leaks,
        check_shutdown_port,
        check_manager_access_restriction,
        check_hostmanager_access_restriction,
        check_tls_enabled,
        check_https_redirection,
        check_tls_protocol_version,
        check_hashed_passwords,
        check_dedicated_admin_user
    ]
    results = []
    for check in checks:
        results.append(check())
    return results


def compute_score(results):
    total = len(results)
    compliant = 0

    for _, status, _ in results: # _ ignore that variable in the tuple., so name, status, message: name and message are ignored and loop only in status
        if status == "COMPLIANT":
            compliant += 1
        if status == "PARTIAL":
            compliant += 0.5
    score = round((compliant / total) * 4, 2)
    if score <= 1:
        level = "Critical"
    elif score <= 2:
        level = "Weak"
    elif score <= 3:
        level = "Moderate"
    else:
        level = "Hardened"
    return score, level


def save_results(results, score, level, outfile):
    os.makedirs(os.path.dirname(outfile), exist_ok=True)
    with open(outfile, "w") as f:
        f.write("=== Apache Tomcat Configuration Audit ===\n\n")
        for name, status, msg in results:
            f.write(f"\n[CHECK] {name:<40} {status}\n")
            if msg:
                f.write(f"    -> {msg}\n")
        f.write("\n")
        f.write(f"Overall Compliance Score: {score}/4 ({level})\n")
    print(f"\n✅ Results saved to {outfile}")


def main():
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("-h", "--help", action="store_true", help="Show this help message and exit")
    args = parser.parse_args()

    if args.help:
        show_help()

    print("=== Apache Tomcat Configuration Audit ===")
    results = run_all_checks()
    score, level = compute_score(results)
    for name, status, msg in results:
        print(f"[CHECK] {name:<40} {status}")
    print(f"\n🔒 Compliance Score: {score}/4 ({level})")
    save_results(results, score, level, CONFIG["RESULT_FILE"])


if __name__ == "__main__":
    main()
