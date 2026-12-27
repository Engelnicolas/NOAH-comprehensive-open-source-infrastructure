# SPDX-License-Identifier: AGPL-3.0-or-later
#
# NOAH - Infra/ovh - the output contract of §16.3, same fields as Infra/aws/.

locals {
  compute_public_ip = one([
    for a in flatten([
      for n in ovh_cloud_instance.compute.current_state.networks : n.addresses
    ]) : a.ip if a.version == 4
  ])

  # null and [] are topology decisions: one interface, no Garage tier.
  # `garage deploy` refuses this file, as it should.
  infra_inventory = {
    provider = "ovh"

    compute_node = {
      name       = local.compute_name
      public_ip  = local.compute_public_ip
      private_ip = null
    }

    bastion      = null
    garage_cidr  = null
    garage_nodes = []
  }
}

output "infra_inventory" {
  description = "The §16.3 contract, also written to infra-inventory.json by main.tf."
  value       = local.infra_inventory
}

output "compute_public_ip" {
  description = "Public IPv4 address: both --node and --node-ip of `cluster preflight`."
  value       = local.compute_public_ip
}

output "default_egress_rules" {
  description = "Egress rules the platform added to the group by itself. Check that TCP 25 is covered before counting on outbound mail."
  value       = one(ovh_cloud_security_group.compute[*].current_state.default_rules)
}
