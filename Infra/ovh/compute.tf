# SPDX-License-Identifier: AGPL-3.0-or-later
#
# NOAH - Infra/ovh - the compute node.

data "ovh_cloud_instance_flavors" "region" {
  service_name = var.project_id
  region       = var.region
}

data "ovh_cloud_instance_images" "region" {
  service_name = var.project_id
  region       = var.region
}

locals {
  flavor_id = one([
    for f in data.ovh_cloud_instance_flavors.region.flavors : f.id
    if f.name == var.compute_flavor
  ])
  image_id = one([
    for i in data.ovh_cloud_instance_images.region.images : i.id
    if i.name == var.compute_image
  ])
}

# Destroying it deletes EVERY key of this name in the project, whoever created
# it: keep name_prefix specific to NOAH.
resource "ovh_cloud_ssh_key" "compute" {
  service_name = var.project_id
  name         = local.compute_name
  public_key   = trimspace(var.compute_ssh_public_key)
}

resource "ovh_cloud_instance" "compute" {
  service_name = var.project_id
  region       = var.region
  name         = local.compute_name
  flavor_id    = local.flavor_id
  image_id     = local.image_id
  ssh_key_name = ovh_cloud_ssh_key.compute.name

  # null lets the platform apply the project's `default` group, which is open
  # to the Internet: only on explicit request (security.tf).
  security_group_ids = var.use_default_security_group ? null : [ovh_cloud_security_group.compute[0].id]

  # The private leg only exists with the Garage tier. The provider adds it to a
  # running instance in place; the operating system is configured by role
  # compute-private-nic.
  networks = concat(
    [{ auto_assign_public_ip = true, network_id = null, subnet_id = null, ip = null }],
    [for n in ovh_cloud_network_private_vrack_subnet.compute : {
      auto_assign_public_ip = null
      network_id            = n.network_id
      subnet_id             = n.id
      ip                    = local.compute_private_ip
    }]
  )

  # E6 - SHELVED, not SHUTOFF, which bills in full.
  power_state = var.power_state == "running" ? "ACTIVE" : "SHELVED"

  # No user_data: changing it reinstalls the machine, and no API credential
  # may ever be written there (E2).

  lifecycle {
    # A new image_id REBUILDS the instance and WIPES its disk. OVHcloud
    # republishes an image under the same name with a new ID: without this
    # line, an ordinary apply would then erase the cluster.
    ignore_changes = [image_id]

    precondition {
      condition     = local.flavor_id != null && local.image_id != null
      error_message = "Flavor ${var.compute_flavor} or image ${var.compute_image} does not exist in region ${var.region}."
    }
  }
}

# Reverse DNS of the mail server. OVHcloud refuses it until the forward A
# record resolves to this address, and external-dns publishes that record from
# the cluster: `noah garage infra` therefore passes mail_ptr_domain only once
# the record is right. The API returns the name with its trailing dot; without
# it here, every apply would replace the resource.
resource "ovh_ip_reverse" "mail" {
  count = var.mail_enabled && var.mail_ptr_domain != "" ? 1 : 0

  ip         = "${local.compute_public_ip}/32"
  ip_reverse = local.compute_public_ip
  reverse    = "${trimsuffix(var.mail_ptr_domain, ".")}."
}
