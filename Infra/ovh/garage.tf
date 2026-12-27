# SPDX-License-Identifier: AGPL-3.0-or-later
#
# NOAH - Infra/ovh - the Garage tier, off while node_count is 0.
#
# E1 - it lives in a SECOND Public Cloud project, reached through the `storage`
# provider: whoever holds the key of the compute project cannot snapshot the
# Garage volumes. Security groups and networks do not cross projects, hence:
#   - one private network per project, joined by the vRack because they carry
#     the same VLAN. Both projects must be attached to the SAME vRack;
#   - one subnet per network over the same prefix, with disjoint pools, since
#     each project hands out addresses without knowing the other's;
#   - rules by address, not by group reference.

locals {
  garage_enabled = var.node_count > 0

  garage_zones = var.node_count == 3 ? ["site-a", "site-a", "site-b"] : ["site-a", "site-b"]
  garage_names = [for i in range(var.node_count) : "garage-${substr("abc", i, 1)}"]
  garage_ips   = [for i in range(var.node_count) : cidrhost(var.garage_subnet_cidr, 20 + i)]

  compute_private_ip = local.garage_enabled ? cidrhost(var.garage_subnet_cidr, 10) : null

  garage_flavor_id = local.garage_enabled ? one([
    for f in data.ovh_cloud_instance_flavors.garage[0].flavors : f.id
    if f.name == var.garage_flavor
  ]) : null
  garage_image_id = local.garage_enabled ? one([
    for i in data.ovh_cloud_instance_images.garage[0].images : i.id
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

# --- Compute project: one leg on the segment --------------------------------

resource "ovh_cloud_network_private_vrack" "compute" {
  count = local.garage_enabled ? 1 : 0

  service_name = var.project_id
  region       = var.region
  name         = "${var.name_prefix}-garage"
  vlan_id      = var.garage_vlan_id
}

resource "ovh_cloud_network_private_vrack_subnet" "compute" {
  count = local.garage_enabled ? 1 : 0

  service_name = var.project_id
  region       = var.region
  network_id   = ovh_cloud_network_private_vrack.compute[0].id
  name         = "${var.name_prefix}-garage"
  cidr         = var.garage_subnet_cidr
  dhcp_enabled = true

  # NO gateway_ip: a second default route on the compute node would cut its
  # public address off.
  allocation_pools = [{
    start = cidrhost(var.garage_subnet_cidr, 10)
    end   = cidrhost(var.garage_subnet_cidr, 19)
  }]

  lifecycle {
    # The attribute is computed: should the platform pick a gateway by itself,
    # stop here, before the compute node is attached.
    postcondition {
      condition     = self.gateway_ip == null || self.gateway_ip == ""
      error_message = "OVHcloud gave the compute-side subnet a gateway. Attaching it would add a second default route to the compute node and cut its public address off."
    }
  }
}

# --- Storage project --------------------------------------------------------

data "ovh_cloud_instance_flavors" "garage" {
  count    = local.garage_enabled ? 1 : 0
  provider = ovh.storage

  service_name = var.garage_project_id
  region       = var.region
}

data "ovh_cloud_instance_images" "garage" {
  count    = local.garage_enabled ? 1 : 0
  provider = ovh.storage

  service_name = var.garage_project_id
  region       = var.region
}

resource "ovh_cloud_network_private_vrack" "garage" {
  count    = local.garage_enabled ? 1 : 0
  provider = ovh.storage

  service_name = var.garage_project_id
  region       = var.region
  name         = "${var.name_prefix}-garage"
  vlan_id      = var.garage_vlan_id
}

resource "ovh_cloud_network_private_vrack_subnet" "garage" {
  count    = local.garage_enabled ? 1 : 0
  provider = ovh.storage

  service_name    = var.garage_project_id
  region          = var.region
  network_id      = ovh_cloud_network_private_vrack.garage[0].id
  name            = "${var.name_prefix}-garage"
  cidr            = var.garage_subnet_cidr
  dhcp_enabled    = true
  gateway_ip      = cidrhost(var.garage_subnet_cidr, 1)
  dns_nameservers = ["213.186.33.99"]

  allocation_pools = [{
    start = cidrhost(var.garage_subnet_cidr, 20)
    end   = cidrhost(var.garage_subnet_cidr, 99)
  }]
}

# E4 - egress through a managed gateway, never through the compute node.
resource "ovh_cloud_gateway" "garage" {
  count    = local.garage_enabled ? 1 : 0
  provider = ovh.storage

  service_name = var.garage_project_id
  region       = var.region
  name         = "${var.name_prefix}-garage"
  subnet_ids   = [ovh_cloud_network_private_vrack_subnet.garage[0].id]

  external_gateway = {
    enabled = true
    model   = "S"
  }
}

resource "ovh_cloud_security_group" "garage" {
  count    = local.garage_enabled && !var.use_default_security_group ? 1 : 0
  provider = ovh.storage

  service_name = var.garage_project_id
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
  count    = local.garage_enabled ? 1 : 0
  provider = ovh.storage

  service_name = var.garage_project_id
  name         = "${var.name_prefix}-garage"
  public_key   = trimspace(var.garage_ssh_public_key)
}

# G18 - standalone, so that the ZFS pool outlives the instance.
resource "ovh_cloud_storage_block_volume" "garage" {
  count    = var.node_count
  provider = ovh.storage

  service_name = var.garage_project_id
  region       = var.region
  name         = "${local.garage_names[count.index]}-data"
  size         = var.garage_data_size
  volume_type  = "HIGH_SPEED_GEN2"
  encryption   = { enabled = true }
}

resource "ovh_cloud_instance" "garage" {
  count    = var.node_count
  provider = ovh.storage

  service_name = var.garage_project_id
  region       = var.region
  name         = local.garage_names[count.index]
  flavor_id    = local.garage_flavor_id
  image_id     = local.garage_image_id
  ssh_key_name = ovh_cloud_ssh_key.garage[0].name

  security_group_ids = var.use_default_security_group ? null : [ovh_cloud_security_group.garage[0].id]

  # Private interface only: no public address.
  networks = [{
    network_id = ovh_cloud_network_private_vrack.garage[0].id
    subnet_id  = ovh_cloud_network_private_vrack_subnet.garage[0].id
    ip         = local.garage_ips[count.index]
  }]

  volumes = [{ id = ovh_cloud_storage_block_volume.garage[count.index].id }]

  power_state = var.power_state == "running" ? "ACTIVE" : "SHELVED"

  lifecycle {
    ignore_changes = [image_id] # see compute.tf

    precondition {
      condition     = local.garage_flavor_id != null && local.garage_image_id != null
      error_message = "Flavor ${var.garage_flavor} or image ${var.compute_image} does not exist in region ${var.region} of the storage project."
    }
  }

  # First boot already needs the way out.
  depends_on = [ovh_cloud_gateway.garage]
}

# A warning, not a refusal, like own_security_group.
check "own_storage_key" {
  assert {
    condition     = !local.garage_enabled || var.garage_client_id != null
    error_message = "The storage project is driven with the same API credentials as the compute project: a theft of that key also exposes the Garage volumes (E1). File garage_client_id and garage_client_secret with `garage admin set-cloud --provider ovh`."
  }
}
