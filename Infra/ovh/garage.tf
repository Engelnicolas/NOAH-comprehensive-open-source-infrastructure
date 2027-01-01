# SPDX-License-Identifier: AGPL-3.0-or-later
#
# NOAH - Infra/ovh - the Garage tier, off while node_count is 0.
#
# Same project and same API key as the compute node (DESIGN.md H12): whoever
# holds that key can delete the cluster AND its backups. Accepted by the owner.
#
# One private network, WITHOUT a gateway: with one, the compute node would get a
# second default route at first boot and lose its public address. The Garage
# nodes therefore go out through a public address of their own, on which nothing
# comes in: their nftables table, loaded at boot before SSH, sees to it, and the
# security group too where OVHcloud lets NOAH create one (H14).

locals {
  garage_enabled = var.node_count > 0

  garage_zones = var.node_count == 3 ? ["site-a", "site-a", "site-b"] : ["site-a", "site-b"]
  garage_names = [for i in range(var.node_count) : "garage-${substr("abc", i, 1)}"]
  garage_ips   = [for i in range(var.node_count) : cidrhost(var.garage_subnet_cidr, 20 + i)]

  compute_private_ip = local.garage_enabled ? cidrhost(var.garage_subnet_cidr, 10) : null

  garage_flavor_id = local.garage_enabled ? one([
    for f in data.ovh_cloud_instance_flavors.region.flavors : f.id
    if f.name == var.garage_flavor
  ]) : null
  garage_image_id = local.garage_enabled ? one([
    for i in data.ovh_cloud_instance_images.region.images : i.id
    if i.name == var.compute_image
  ]) : null

  garage_ingress = concat(
    [
      for port, description in {
        22   = "Administration SSH, relayed by the compute node"
        443  = "S3 API behind the TLS proxy"
        3900 = "S3 API in the clear, only with garage deploy --no-tls"
      } : { port = tonumber(port), cidr = "${cidrhost(var.garage_subnet_cidr, 10)}/32", description = description }
    ],
    # Between Garage nodes only. 3903, the administration API, has no rule on
    # purpose: it listens on the loopback.
    [for ip in local.garage_ips : { port = 3901, cidr = "${ip}/32", description = "Garage RPC" }]
  )
}

resource "ovh_cloud_network_private_vrack" "garage" {
  count = local.garage_enabled ? 1 : 0

  service_name = var.project_id
  region       = var.region
  name         = "${var.name_prefix}-garage"
  vlan_id      = var.garage_vlan_id
}

resource "ovh_cloud_network_private_vrack_subnet" "garage" {
  count = local.garage_enabled ? 1 : 0

  service_name = var.project_id
  region       = var.region
  network_id   = ovh_cloud_network_private_vrack.garage[0].id
  name         = "${var.name_prefix}-garage"
  cidr         = var.garage_subnet_cidr
  dhcp_enabled = true

  # NO gateway_ip: see the top of this file.

  # The pool must contain the addresses set here (.10, .20 to .22): OVHcloud
  # refuses others. And it must start below them: the DHCP service takes the first ones
  # for itself, before any machine exists.
  allocation_pools = [{
    start = cidrhost(var.garage_subnet_cidr, 2)
    end   = cidrhost(var.garage_subnet_cidr, 99)
  }]

  lifecycle {
    # The attribute is computed: should the platform pick a gateway by itself,
    # stop here, before the compute node is attached.
    postcondition {
      condition     = self.gateway_ip == null || self.gateway_ip == ""
      error_message = "OVHcloud gave the private subnet a gateway. Attaching it would add a second default route to the compute node and cut its public address off."
    }
  }
}

resource "ovh_cloud_security_group" "garage" {
  count = local.garage_enabled && !var.use_default_security_group ? 1 : 0

  service_name = var.project_id
  region       = var.region
  name         = "${var.name_prefix}-garage"
  description  = "NOAH Garage nodes - S3 and SSH from the compute node, RPC between nodes"

  rule = [
    for r in local.garage_ingress : {
      direction        = "INGRESS"
      ethernet_type    = "IPV4"
      protocol         = "TCP"
      port_range_min   = r.port
      port_range_max   = r.port
      remote_ip_prefix = r.cidr
      description      = r.description
    }
  ]
}

resource "ovh_cloud_ssh_key" "garage" {
  count = local.garage_enabled ? 1 : 0

  service_name = var.project_id
  name         = "${var.name_prefix}-garage"
  public_key   = trimspace(var.garage_ssh_public_key)
}

# G18 - standalone, so that the ZFS pool outlives the instance.
resource "ovh_cloud_storage_block_volume" "garage" {
  count = var.node_count

  service_name = var.project_id
  region       = var.region
  name         = "${local.garage_names[count.index]}-data"
  size         = var.garage_data_size
  volume_type  = "HIGH_SPEED_GEN2"
  encryption   = { enabled = true }
}

resource "ovh_cloud_instance" "garage" {
  count = var.node_count

  service_name = var.project_id
  region       = var.region
  name         = local.garage_names[count.index]
  flavor_id    = local.garage_flavor_id
  image_id     = local.garage_image_id
  ssh_key_name = ovh_cloud_ssh_key.garage[0].name

  security_group_ids = var.use_default_security_group ? null : [ovh_cloud_security_group.garage[0].id]

  user_data = base64encode(templatefile("${path.module}/garage-firewall.yaml.tftpl", {
    compute_ip = local.compute_private_ip
    garage_ips = join(", ", local.garage_ips)
  }))

  # Public interface for the way out only: S3, SSH and RPC use the private one.
  networks = [
    { auto_assign_public_ip = true, network_id = null, subnet_id = null, ip = null },
    {
      auto_assign_public_ip = null
      network_id            = ovh_cloud_network_private_vrack.garage[0].id
      subnet_id             = ovh_cloud_network_private_vrack_subnet.garage[0].id
      ip                    = local.garage_ips[count.index]
    },
  ]

  volumes = [{ id = ovh_cloud_storage_block_volume.garage[count.index].id }]

  power_state = var.power_state == "running" ? "ACTIVE" : "SHELVED"

  lifecycle {
    # image_id: see compute.tf. A new user_data reinstalls the machine too.
    ignore_changes = [image_id, user_data]

    precondition {
      condition     = local.garage_flavor_id != null && local.garage_image_id != null
      error_message = "Flavor ${var.garage_flavor} or image ${var.compute_image} does not exist in region ${var.region}."
    }
  }
}
