# SPDX-License-Identifier: AGPL-3.0-or-later
#
# NOAH - Infra/ovh - security group of the compute node.
#
# Same openings as Infra/aws/security.tf and as the nftables table of role
# host-firewall, which stays installed on this target (H4).
#
# The `default` group of a project is neither used nor modified. Read on a new
# project on 27 December 2026: it accepts ALL inbound traffic, IPv4 and IPv6,
# and leaves TCP 25, 465 and 587 out of its egress rules.
#
# Inbound IPv6 has no rule, so it is closed: NOAH publishes IPv4 only.
#
# Egress is not declared either: the platform adds its own default egress rules
# to every new group and the provider keeps them out of `rule`. The output
# default_egress_rules shows what was really applied.

locals {
  public_ports = merge(
    { http = 80, https = 443 },
    var.mail_enabled ? {
      smtp        = 25
      submissions = 465
      submission  = 587
      imap        = 143
      imaps       = 993
    } : {}
  )

  ingress = concat(
    [
      { protocol = "TCP", port = 22, cidr = var.operator_cidr, description = "Operator SSH" },
      { protocol = "TCP", port = 6443, cidr = var.operator_cidr, description = "Kubernetes API, operator only" },
      { protocol = "ICMP", port = null, cidr = "0.0.0.0/0", description = "ICMP, path MTU discovery included" },
    ],
    [
      for name, port in local.public_ports :
      { protocol = "TCP", port = port, cidr = "0.0.0.0/0", description = "Public ${name}" }
    ],
    var.meet_enabled ? [
      { protocol = "UDP", port = 10000, cidr = "0.0.0.0/0", description = "Jitsi Meet media" },
      { protocol = "TCP", port = 5349, cidr = "0.0.0.0/0", description = "Jitsi Meet TURN relay" },
    ] : []
  )
}

# A warning on every plan and apply, not a refusal.
check "own_security_group" {
  assert {
    condition     = !var.use_default_security_group
    error_message = "The compute node uses the `default` security group of the project, open to all: SSH is exposed until the host firewall is installed, and that firewall is then the only filter. Garage nodes, if any, rely on theirs alone, loaded at boot. Test only."
  }
}

resource "ovh_cloud_security_group" "compute" {
  count = var.use_default_security_group ? 0 : 1

  service_name = var.project_id
  region       = var.region
  name         = local.compute_name
  description  = "NOAH compute node - operator SSH and API, public web and mail"

  rule = [
    for r in local.ingress : {
      direction        = "INGRESS"
      ethernet_type    = "IPV4"
      protocol         = r.protocol
      port_range_min   = r.port
      port_range_max   = r.port
      remote_ip_prefix = r.cidr
      description      = r.description
    }
  ]
}
