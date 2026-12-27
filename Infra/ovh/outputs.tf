# SPDX-License-Identifier: AGPL-3.0-or-later
#
# NOAH - Infra/ovh - the output contract of §16.3, same fields as Infra/aws/.

locals {
  compute_ipv4 = [
    for a in flatten([
      for n in ovh_cloud_instance.compute.current_state.networks : n.addresses
    ]) : a.ip if a.version == 4
  ]

  # With the Garage tier the node also has a private address: the public one is
  # outside that segment. Do not test the network ID against null, as the
  # provider documents it: the API returns "" (27 December 2026).
  compute_public_ip = one([
    for ip in local.compute_ipv4 : ip
    if cidrhost("${ip}/${split("/", var.garage_subnet_cidr)[1]}", 0) != cidrhost(var.garage_subnet_cidr, 0)
  ])

  # Without a Garage tier the nulls and [] are topology decisions, and
  # `garage deploy` refuses the file, as it should.
  infra_inventory = {
    provider = "ovh"
    egress   = local.garage_enabled ? "managed-gateway" : null

    compute_node = {
      name       = local.compute_name
      public_ip  = local.compute_public_ip
      private_ip = local.compute_private_ip
    }

    bastion     = local.garage_enabled ? local.compute_name : null
    garage_cidr = local.garage_enabled ? var.garage_subnet_cidr : null

    garage_nodes = [
      for i in range(var.node_count) : {
        name       = local.garage_names[i]
        public_ip  = null
        private_ip = local.garage_ips[i]
        zone       = local.garage_zones[i]
        capacity   = "${var.garage_data_size}G"

        # The disk serial is the volume ID, but the link is named virtio-... or
        # scsi-0QEMU_QEMU_HARDDISK_... after the flavor's bus, and carries 20
        # characters of it or all of them. Role garage-zfs expands the pattern
        # and refuses anything but exactly one disk.
        data_device = "/dev/disk/by-id/*_${substr(ovh_cloud_storage_block_volume.garage[i].id, 0, 20)}*"
      }
    ]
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
