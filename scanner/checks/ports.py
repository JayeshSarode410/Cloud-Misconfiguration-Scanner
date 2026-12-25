"""Find security group rules that open ports to the whole internet.

Known limits: the check does not look at whether a group is attached to anything,
or at network ACLs and routing that might still block the traffic.
"""

import ipaddress

from botocore.exceptions import BotoCoreError, ClientError

from scanner.models import CheckResult, Finding, Severity
from scanner.regions import check_all_regions

# Remote access and data stores: these should never face the internet.
SENSITIVE_PORTS = {
    20: "FTP data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    135: "Windows RPC",
    445: "SMB file sharing",
    1433: "SQL Server",
    1521: "Oracle",
    2375: "Docker API",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    5985: "WinRM",
    5986: "WinRM",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}

# Websites are meant to be public, so these are not reported on their own.
WEB_PORTS = {80, 443}

PROTOCOL_NAMES = {"6": "tcp", "17": "udp"}


def check_ports(session) -> CheckResult:
    """Check the security groups in every region enabled for the account."""
    return check_all_regions(session, _check_region)


def _check_region(region: str, ec2) -> CheckResult:
    result = CheckResult()
    try:
        for page in ec2.get_paginator("describe_security_groups").paginate():
            for group in page["SecurityGroups"]:
                for rule in group["IpPermissions"]:
                    finding = _check_rule(region, group, rule)
                    if finding:
                        result.findings.append(finding)
    except (ClientError, BotoCoreError) as error:
        result.errors.append(f"EC2: could not read security groups in {region}: {error}")
    return result


def _check_rule(region: str, group: dict, rule: dict) -> Finding | None:
    sources = [r["CidrIp"] for r in rule.get("IpRanges", [])]
    sources += [r["CidrIpv6"] for r in rule.get("Ipv6Ranges", [])]
    open_sources = [cidr for cidr in sources if _is_internet(cidr)]
    if not open_sources:
        return None

    protocol = PROTOCOL_NAMES.get(rule["IpProtocol"], rule["IpProtocol"])
    if protocol == "-1":
        first, last, opened = 0, 65535, "all ports and protocols"
    elif protocol in ("tcp", "udp"):
        first, last = rule["FromPort"], rule["ToPort"]
        opened = f"{protocol.upper()} port {first}" if first == last else (
            f"{protocol.upper()} ports {first}-{last}"
        )
    else:
        return None  # ICMP (ping) and similar protocols have no ports

    if protocol != "udp" and first == last and first in WEB_PORTS:
        return None

    exposed = [
        f"{name} ({port})" for port, name in SENSITIVE_PORTS.items() if first <= port <= last
    ]
    description = (
        f"This security group allows {opened} from "
        f"{', '.join(open_sources)}, so anyone on the internet can try to connect to "
        "anything that uses this group."
    )
    if exposed:
        shown = ", ".join(exposed[:5]) + (" and more" if len(exposed) > 5 else "")
        description += f" This includes {shown}."

    return Finding(
        check_id="ec2-open-sensitive-port" if exposed else "ec2-open-port",
        severity=Severity.HIGH if exposed else Severity.MEDIUM,
        service="EC2",
        resource=f"{group['GroupName']} ({group['GroupId']})",
        region=region,
        title=f"{opened[0].upper()}{opened[1:]} open to the internet",
        description=description,
        remediation=(
            "Limit the rule's source to the IP addresses that need access, or delete the "
            "rule. For remote logins, consider AWS Systems Manager Session Manager, which "
            "needs no open port."
        ),
    )


def _is_internet(cidr: str) -> bool:
    """True for 0.0.0.0/0 and ::/0, and for near-total ranges such as 0.0.0.0/1."""
    network = ipaddress.ip_network(cidr, strict=False)
    return network.prefixlen < (8 if network.version == 4 else 16)
