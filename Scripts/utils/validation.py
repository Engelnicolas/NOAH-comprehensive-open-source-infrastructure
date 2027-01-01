# SPDX-License-Identifier: AGPL-3.0-or-later
"""Rules shared by the command line and the installer."""

import ipaddress
import re

import click

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DOMAIN = re.compile(rf"(?:{_LABEL}\.)+[a-z]{{2,63}}")
SSH_USER = re.compile(r"[a-z_][a-z0-9_-]{0,31}")


def validate_operator_cidr(operator_cidr: str | None) -> str:
    """Same rule as Infra/aws/variables.tf: one IPv4 prefix, never the world."""
    if not operator_cidr:
        raise click.UsageError(
            "--operator-cidr <your-ip>/32 is required: the only source allowed to "
            "reach SSH and the Kubernetes API. The Cilium host policy uses it on "
            "every target, and so does the nftables host firewall outside AWS "
            "(docs/DESIGN.md F6, H4)."
        )
    try:
        network = ipaddress.IPv4Network(operator_cidr, strict=False)
    except ValueError as exc:
        raise click.UsageError(f"--operator-cidr {operator_cidr}: {exc}") from exc
    if network.prefixlen == 0:
        raise click.UsageError(
            "--operator-cidr 0.0.0.0/0 would open SSH and the Kubernetes API to "
            "the Internet. Give your own address, e.g. 203.0.113.7/32."
        )
    return str(network)
