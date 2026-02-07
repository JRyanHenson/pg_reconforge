#!/usr/bin/env python3
"""Interactive helper for Proving Grounds scan artifacts and notes."""

from __future__ import annotations

import argparse
import ipaddress
import shutil
import subprocess
import sys
import textwrap
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Set, Tuple


@dataclass(frozen=True, order=True)
class ServicePort:
    proto: str
    port: int
    service: str


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build Proving Grounds scan artifacts and notes."
    )
    parser.add_argument("--target", help="Target IP address.")
    parser.add_argument("--name", help="Proving Grounds exercise name.")
    parser.add_argument(
        "--artifacts-dir",
        help="Directory where artifacts and notes will be written.",
    )
    parser.add_argument(
        "--run-all-scans",
        action="store_true",
        help="Run all recommended scans (including full UDP).",
    )
    parser.add_argument(
        "--run-default-scans",
        action="store_true",
        help="Run default scans only (TCP quick/full + UDP quick).",
    )
    parser.add_argument(
        "--skip-all-scans",
        action="store_true",
        help="Skip all scans and generate notes from existing XML files in NMAP/.",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Non-interactive mode. Requires --target, --name, and --artifacts-dir.",
    )
    return parser.parse_args()


def prompt_non_empty(label: str) -> str:
    while True:
        value = input(label).strip()
        if value:
            return value
        print("Value cannot be empty.")


def prompt_target() -> str:
    while True:
        target = input("Target IP address: ").strip()
        if not target:
            print("IP address cannot be empty.")
            continue
        try:
            ipaddress.ip_address(target)
            return target
        except ValueError:
            print("Invalid IP address format. Example: 192.168.45.123")


def prompt_yes_no(label: str, default: bool) -> bool:
    hint = "Y/n" if default else "y/N"
    while True:
        value = input(f"{label} [{hint}]: ").strip().lower()
        if not value:
            return default
        if value in {"y", "yes"}:
            return True
        if value in {"n", "no"}:
            return False
        print("Please answer y or n.")


def slugify(name: str) -> str:
    allowed = "-_.() "
    clean = "".join(c for c in name if c.isalnum() or c in allowed).strip()
    return "_".join(clean.split()) or "pg_exercise"


def safe_mkdir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def build_scan_profiles(target: str, nmap_dir: Path) -> List[Tuple[str, str, List[str], bool]]:
    return [
        (
            "TCP Quick",
            "Quick TCP discovery (top ports + default scripts/service detection).",
            ["nmap", "-sC", "-sV", "--top-ports", "1000", "-T4", "-oA", str(nmap_dir / "tcp_quick"), target],
            True,
        ),
        (
            "TCP Full",
            "Full TCP port scan (all ports + scripts/service detection).",
            ["nmap", "-p-", "-sC", "-sV", "-T4", "-oA", str(nmap_dir / "tcp_full"), target],
            True,
        ),
        (
            "UDP Quick",
            "Quick UDP scan (top UDP ports, open ports only).",
            ["nmap", "-sU", "--top-ports", "200", "--open", "-T4", "-oA", str(nmap_dir / "udp_quick"), target],
            True,
        ),
        (
            "UDP Full",
            "Full UDP scan on all ports (can take a long time).",
            ["nmap", "-sU", "-p-", "--open", "-T4", "-oA", str(nmap_dir / "udp_full"), target],
            False,
        ),
    ]


def run_scan(command: List[str]) -> int:
    print(f"\nRunning: {' '.join(command)}")
    process = subprocess.run(command)
    return process.returncode


def parse_open_services(xml_file: Path) -> Set[ServicePort]:
    results: Set[ServicePort] = set()
    try:
        tree = ET.parse(xml_file)
    except ET.ParseError:
        return results

    root = tree.getroot()
    for host in root.findall("host"):
        for ports in host.findall("ports"):
            for port in ports.findall("port"):
                state_el = port.find("state")
                if state_el is None or state_el.get("state") != "open":
                    continue
                proto = port.get("protocol", "tcp").lower()
                port_id = port.get("portid", "0")
                try:
                    port_num = int(port_id)
                except ValueError:
                    continue
                service_el = port.find("service")
                service_name = "unknown"
                if service_el is not None:
                    service_name = service_el.get("name", "unknown")
                results.add(ServicePort(proto=proto, port=port_num, service=service_name.lower()))
    return results


def collect_services_from_xml(files: Iterable[Path]) -> List[ServicePort]:
    combined: Set[ServicePort] = set()
    for xml_file in files:
        combined |= parse_open_services(xml_file)
    return sorted(combined)


def service_display_name(service: str) -> str:
    mapping = {
        "http": "HTTP",
        "https": "HTTPS",
        "ssh": "SSH",
        "ftp": "FTP",
        "smb": "SMB",
        "microsoft-ds": "SMB",
        "netbios-ssn": "NetBIOS/SMB",
        "msrpc": "MSRPC",
        "ldap": "LDAP",
        "kerberos": "Kerberos",
        "domain": "DNS",
        "dns": "DNS",
        "mysql": "MySQL",
        "postgresql": "PostgreSQL",
        "mssql": "MSSQL",
        "rdp": "RDP",
        "winrm": "WinRM",
        "smtp": "SMTP",
        "pop3": "POP3",
        "imap": "IMAP",
        "snmp": "SNMP",
        "rpcbind": "RPCbind",
        "nfs": "NFS",
        "vnc": "VNC",
    }
    return mapping.get(service, service.upper() if service != "unknown" else "Unknown Service")


def service_hint_block(service: str, port: int, proto: str, target: str) -> str:
    hints = {
        "http": [
            f"Run: ffuf -u http://{target}:{port}/FUZZ -w /usr/share/wordlists/dirb/common.txt",
            f"Run: nikto -h http://{target}:{port}",
            "Check source comments, hidden endpoints, and default credentials.",
            "Resource: HackTricks > Pentesting Web and PortSwigger Web Security Academy.",
        ],
        "https": [
            f"Run: sslscan {target}:{port}",
            f"Run: ffuf -k -u https://{target}:{port}/FUZZ -w /usr/share/wordlists/dirb/common.txt",
            "Inspect certificate metadata for hostnames and org clues.",
            "Resource: OWASP Testing Guide and PortSwigger Academy.",
        ],
        "ssh": [
            f"Run: ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no user@{target} -p {port}",
            "Try discovered creds from SMB/web/database immediately.",
            "Check if private keys or backup keys are exposed via other services.",
            "Resource: HackTricks > SSH and PayloadsAllTheThings > SSH.",
        ],
        "ftp": [
            f"Run: ftp {target} {port}",
            "Check anonymous login and writable directories.",
            "Download all files and inspect for credentials/scripts/source code.",
            "Resource: HackTricks > FTP and ippsec walkthroughs for FTP footholds.",
        ],
        "smb": [
            f"Run: smbclient -N -L //{target}",
            f"Run: enum4linux-ng -A {target}",
            "Map shares, read SYSVOL/NETLOGON equivalents, and harvest usernames.",
            "Resource: HackTricks > SMB and NetExec/CME documentation.",
        ],
        "ldap": [
            f"Run: ldapsearch -x -H ldap://{target}:{port} -s base namingcontexts",
            "Collect users, groups, and domain naming contexts early.",
            "Cross-check usernames in password spray and AS-REP roasting paths.",
            "Resource: HackTricks > LDAP and TheHackerRecipes (AD).",
        ],
        "kerberos": [
            f"Run: kerbrute userenum --dc {target} users.txt -d <domain>",
            "Test for AS-REP roastable users and weak service account passwords.",
            "Correlate with LDAP/SMB findings before heavy brute force.",
            "Resource: TheHackerRecipes > Kerberos and HackTricks AD methodology.",
        ],
        "domain": [
            f"Run: dig axfr @${{TARGET_DNS:-{target}}} <domain>",
            f"Run: dnsrecon -n {target} -d <domain>",
            "Look for internal hostnames that imply management panels or file shares.",
            "Resource: HackTricks > DNS and OWASP Amass docs.",
        ],
        "dns": [
            f"Run: dig axfr @${{TARGET_DNS:-{target}}} <domain>",
            f"Run: dnsrecon -n {target} -d <domain>",
            "Look for zone transfer, wildcard, and split-horizon leakage.",
            "Resource: HackTricks > DNS and OWASP Amass docs.",
        ],
        "snmp": [
            f"Run: snmpwalk -v2c -c public {target}:{port}",
            "Try common communities (public/private) and parse process/user data.",
            "SNMP often leaks software versions, routes, and credential hints.",
            "Resource: HackTricks > SNMP and SecLists SNMP wordlists.",
        ],
        "mysql": [
            f"Run: mysql -h {target} -P {port} -u root -p",
            "Test blank/default credentials in lab environments.",
            "Enumerate databases/tables for password reuse and web app linkage.",
            "Resource: HackTricks > MySQL and GTFOBins for post-login abuse.",
        ],
        "postgresql": [
            f"Run: psql -h {target} -p {port} -U postgres",
            "Check `COPY ... PROGRAM` and extension abuse for command execution.",
            "Extract credentials from app-related schemas.",
            "Resource: HackTricks > PostgreSQL and PayloadsAllTheThings SQLi notes.",
        ],
        "mssql": [
            f"Run: impacket-mssqlclient <user>:<pass>@{target} -port {port}",
            "Check xp_cmdshell and SQL Agent job execution paths.",
            "Gather linked servers and credential material from tables.",
            "Resource: HackTricks > MSSQL and NetExec MSSQL modules.",
        ],
        "winrm": [
            f"Run: evil-winrm -i {target} -u <user> -p <pass>",
            "Prioritize credential reuse from SMB/LDAP/web before brute force.",
            "Once in, collect PowerShell history and token privileges quickly.",
            "Resource: HackTricks > WinRM and Evil-WinRM documentation.",
        ],
        "rdp": [
            f"Run: xfreerdp /v:{target}:{port} /u:<user> /p:<pass> /cert:ignore",
            "Test NLA requirements and account lockout policy safely.",
            "If GUI access works, check saved creds, browser data, and docs.",
            "Resource: HackTricks > RDP and Windows privesc checklists.",
        ],
    }

    selected = hints.get(
        service,
        [
            f"Enumerate {service_display_name(service)} on {proto}/{port} with nmap NSE scripts.",
            "Check default credentials, anonymous access, and known CVEs for detected version.",
            "Correlate findings with credential reuse and local file disclosure opportunities.",
            "Resource: HackTricks service index and searchsploit for version-specific paths.",
        ],
    )

    return "\n".join(selected)


def generate_notes_md(
    target: str,
    exercise_name: str,
    nmap_dir: Path,
    scans_run: List[Tuple[str, List[str], int]],
    open_services: List[ServicePort],
) -> str:
    nmap_outputs = []
    if scans_run:
        for label, cmd, rc in scans_run:
            status = "OK" if rc == 0 else f"FAILED({rc})"
            nmap_outputs.append(f"- {label}: `{status}` | `{' '.join(cmd)}`")
    else:
        nmap_outputs.append("- No scans were run from this script.")

    xml_files = sorted(nmap_dir.glob("*.xml"))
    if xml_files:
        nmap_outputs.append("- XML files: " + ", ".join(f"`{f.name}`" for f in xml_files))

    service_sections = []
    if open_services:
        for svc in open_services:
            svc_title = service_display_name(svc.service)
            port_label = f"{svc.port}" if svc.proto == "tcp" else f"{svc.port}/{svc.proto}"
            section = textwrap.dedent(
                f"""
                ### {svc_title} Enumeration Port {port_label}

                ```
                {service_hint_block(svc.service, svc.port, svc.proto, target)}
                ```
                """
            ).strip()
            service_sections.append(section)
    else:
        service_sections.append(
            "### Service Enumeration Port XX\n\n```\nNo open services parsed yet. Review NMAP output and update manually.\n```"
        )

    lines = [
        "**Metadata**",
        "",
        f"- Exercise Name: {exercise_name}",
        f"- IP Address: {target}",
        "- Hostname:",
        "- OS:",
        "- Found Credentials/Users:",
        "",
        "Main Objectives:",
        "",
        "Local.txt =",
        "Proof.txt =",
        "",
        "**Enumeration**",
        "",
        "1. NMAP Scans Output (TCP/UDP)",
        "",
        "```",
        *nmap_outputs,
        "```",
        "",
        "2. Service Enumeration",
        "",
        "\n\n".join(service_sections),
        "",
        "3. Possible Exploits",
        "",
        "```",
        "",
        "```",
        "",
        "4. Other Notes",
        "",
        "```",
        "",
        "```",
        "",
        "**Initial Foothold**",
        "",
        "1. Exploit Steps",
        "",
        "```",
        "",
        "```",
        "",
        "2. Shell Access",
        "",
        "```",
        "",
        "```",
        "",
        "**Post-Exploitation**",
        "",
        "1. Shell / Context (reference)",
        "",
        "```",
        "",
        "```",
        "",
        "2. Identity & System Info",
        "",
        "```",
        "",
        "```",
        "",
        "3. Environment Info",
        "",
        "```",
        "",
        "```",
        "",
        "4. Users & Groups",
        "",
        "```",
        "",
        "```",
        "",
        "5. AD Enumeration",
        "",
        "```",
        "# Powershell",
        "",
        "Get-ADUser -Filter * (domain joined)",
        "Get-ADGroup -Filter *",
        "Get-ADGroupMember \"Domain Admins\"",
        "```",
        "",
        "6. Privileges & Tokens",
        "",
        "```",
        "",
        "```",
        "",
        "8. Processes & Services",
        "",
        "```",
        "",
        "```",
        "",
        "9. Scheduled Tasks",
        "",
        "```",
        "",
        "```",
        "",
        "10. Network",
        "",
        "```",
        "",
        "```",
        "",
        "11. Software",
        "",
        "```",
        "",
        "```",
        "",
        "12. Shares & Drivers",
        "",
        "```",
        "",
        "```",
        "",
        "13. Loot Files & Credentials",
        "",
        "```",
        "",
        "```",
        "",
        "5. Automated Enumeration",
        "",
        "```",
        "",
        "```",
        "",
        "5. Possible PE Paths",
        "",
        "```",
        "",
        "```",
        "",
        "**Privilege Escalation**",
        "",
        "1. PE Steps",
        "",
        "```",
        "",
        "```",
        "",
        "2. Notes",
        "",
        "```",
        "",
        "```",
    ]
    return "\n".join(lines).strip() + "\n"


def main() -> int:
    args = parse_args()

    if shutil.which("nmap") is None:
        print("Error: nmap not found in PATH.")
        return 1

    if sum(
        [
            bool(args.run_all_scans),
            bool(args.run_default_scans),
            bool(args.skip_all_scans),
        ]
    ) > 1:
        print("Error: choose only one of --run-all-scans, --run-default-scans, --skip-all-scans.")
        return 2

    auto_mode = args.yes or any([args.target, args.name, args.artifacts_dir])

    print("Proving Grounds Artifact Builder")
    print("-" * 32)

    if auto_mode:
        missing = [flag for flag, val in (("--target", args.target), ("--name", args.name), ("--artifacts-dir", args.artifacts_dir)) if not val]
        if missing:
            print(f"Error: non-interactive mode requires {', '.join(missing)}.")
            return 2
        target = args.target.strip()
        try:
            ipaddress.ip_address(target)
        except ValueError:
            print("Error: invalid --target IP address format.")
            return 2
        exercise_name = args.name.strip()
        artifact_input = args.artifacts_dir.strip()
    else:
        target = prompt_target()
        exercise_name = prompt_non_empty("Proving Grounds Exercise Name: ")
        artifact_input = prompt_non_empty("Artifacts base directory: ")

    artifacts_dir = safe_mkdir(Path(artifact_input).expanduser().resolve())
    nmap_dir = safe_mkdir(artifacts_dir / "NMAP")

    print("\nRecommended scans:")
    scans = build_scan_profiles(target, nmap_dir)
    scans_run: List[Tuple[str, List[str], int]] = []

    for label, description, command, default_run in scans:
        print(f"\n- {label}: {description}")
        print(f"  Command: {' '.join(command)}")
        if label == "UDP Full":
            print("  Warning: full UDP scan can take a very long time.")

        if args.skip_all_scans:
            should_run = False
        elif args.run_all_scans:
            should_run = True
        elif args.run_default_scans:
            should_run = default_run
        elif auto_mode:
            should_run = default_run
        else:
            should_run = prompt_yes_no(f"Run {label}?", default=default_run)

        if should_run:
            rc = run_scan(command)
            scans_run.append((label, command, rc))
        else:
            print(f"Skipped {label}.")

    xml_files = sorted(nmap_dir.glob("*.xml"))
    open_services = collect_services_from_xml(xml_files)

    md_name = slugify(exercise_name) + ".md"
    md_path = artifacts_dir / md_name
    md_contents = generate_notes_md(target, exercise_name, nmap_dir, scans_run, open_services)
    md_path.write_text(md_contents, encoding="utf-8")

    print("\nDone.")
    print(f"NMAP output directory: {nmap_dir}")
    print(f"Notes file: {md_path}")
    if open_services:
        print("Detected open services:")
        for svc in open_services:
            print(f"- {svc.proto}/{svc.port}: {svc.service}")
    else:
        print("No open services parsed from XML outputs.")

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\nInterrupted by user.")
        sys.exit(130)
