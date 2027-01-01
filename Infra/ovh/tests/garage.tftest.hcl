# `tofu -chdir=Infra/ovh test`: providers are mocked, nothing is created and
# infra-inventory.json is not written.

mock_provider "local" {}

mock_provider "ovh" {
  mock_resource "ovh_cloud_network_private_vrack_subnet" {
    defaults = { gateway_ip = "" }
  }
  mock_data "ovh_cloud_instance_flavors" {
    defaults = { flavors = [
      for f in [["f32", "b3-32"], ["f4", "d2-4"]] : {
        id        = f[0], name = f[1], availability_zone = null, description = null, disk = 50,
        ephemeral = 0, is_public = true, location = null, ram = 4096, region = "GRA11", swap = 0, vcpus = 2
      }
    ] }
  }
  mock_data "ovh_cloud_instance_images" {
    defaults = { images = [{
      id       = "img", name = "Ubuntu 26.04", availability_zone = null, created_at = null,
      location = null, min_disk = 0, min_ram = 0, os_type = "linux", region = "GRA11",
      size     = 0, status = "ACTIVE", updated_at = null, visibility = "public"
    }] }
  }
  mock_resource "ovh_cloud_storage_block_volume" {
    defaults = { id = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0" }
  }
  mock_resource "ovh_cloud_instance" {
    defaults = { current_state = {
      flavor          = null, group = null, host_id = null, image = null, location = null,
      locked          = false, name = null, power_state = "ACTIVE", project_id = null,
      security_groups = [], shares = [], ssh_key_name = null, user_id = null, volumes = [],
      networks = [
        { id = "net", subnet_id = "sub", gateway_id = null, addresses = [
        { ip = "10.0.2.10", mac = null, type = "FIXED", version = 4 }] },
        { id = "", subnet_id = "", gateway_id = null, addresses = [
          { ip = "2001:db8::1", mac = null, type = "FIXED", version = 6 },
        { ip = "203.0.113.9", mac = null, type = "FIXED", version = 4 }] },
      ]
    } }
  }
}

variables {
  state_passphrase       = "not-a-real-passphrase"
  project_id             = "11111111111111111111111111111111"
  operator_cidr          = "203.0.113.7/32"
  compute_ssh_public_key = "ssh-ed25519 AAAAcluster"
  garage_ssh_public_key  = "ssh-ed25519 AAAAgarage"
}

run "without_garage" {
  assert {
    condition     = length(ovh_cloud_instance.compute.networks) == 1 && length(ovh_cloud_instance.garage) == 0
    error_message = "node_count = 0 must leave the compute node alone."
  }
  assert {
    condition     = output.infra_inventory.garage_nodes == [] && output.infra_inventory.egress == null
    error_message = "No Garage tier in the contract."
  }
}

run "two_nodes" {
  variables {
    node_count = 2
  }
  assert {
    condition     = output.compute_public_ip == "203.0.113.9"
    error_message = "The private address must not be taken for the public one."
  }
  assert {
    condition     = ovh_cloud_instance.compute.networks[1].ip == "10.0.2.10"
    error_message = "The compute node needs a leg on the Garage segment."
  }
  assert {
    condition = alltrue([
      for i in ovh_cloud_instance.garage :
      i.service_name == var.project_id && i.networks[0].auto_assign_public_ip && startswith(i.networks[1].ip, "10.0.2.2")
    ])
    error_message = "Garage nodes: same project, public way out first, then the private segment."
  }
  assert {
    condition     = output.infra_inventory.egress == "direct" && output.infra_inventory.bastion == "noah-compute"
    error_message = "Contract: own way out, jump through the compute node."
  }
  assert {
    condition     = output.infra_inventory.garage_nodes[1].data_device == "/dev/disk/by-id/*_0b1c2d3e-4f50-6172-8*"
    error_message = "data_device must be built from the volume ID."
  }
  assert {
    condition = alltrue([
      for r in ovh_cloud_security_group.garage[0].rule :
      r.remote_ip_prefix != "0.0.0.0/0" && (r.port_range_min == 3901) == (r.remote_ip_prefix != "10.0.2.10/32")
    ])
    error_message = "S3 and SSH from the compute node only, RPC between Garage nodes only."
  }
}

run "open_group_leaves_the_node_firewall" {
  command = plan
  variables {
    node_count                 = 2
    use_default_security_group = true
  }
  assert {
    condition     = length(ovh_cloud_security_group.garage) == 0 && length(ovh_cloud_security_group.compute) == 0
    error_message = "OVHcloud refuses every security group while port 25 is restricted."
  }
  assert {
    condition = alltrue([
      for i in ovh_cloud_instance.garage :
      strcontains(base64decode(i.user_data), "policy drop;") &&
      strcontains(base64decode(i.user_data), "ip saddr 10.0.2.10 tcp dport { 22, 443, 3900 } accept") &&
      strcontains(base64decode(i.user_data), "ip saddr { 10.0.2.20, 10.0.2.21 } tcp dport 3901 accept")
    ])
    error_message = "Without a security group, the firewall of the node must be there from the first boot."
  }
  expect_failures = [check.own_security_group]
}

run "cluster_key_is_refused" {
  command = plan
  variables {
    node_count            = 2
    garage_ssh_public_key = "ssh-ed25519 AAAAcluster"
  }
  expect_failures = [var.garage_ssh_public_key]
}

run "one_node_is_refused" {
  command = plan
  variables {
    node_count = 1
  }
  expect_failures = [var.node_count]
}
