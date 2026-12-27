# SPDX-License-Identifier: AGPL-3.0-or-later
#
# NOAH - Infra/ovh - the OVHcloud compute node and, on request, the Garage tier.
#
# Same boundary as Infra/aws/ (Garage.md §16.1): machine lifecycle here,
# machine contents in Ansible, a file as the only handover. The Garage tier
# (garage.tf) is off by default: without it there is NO BACKUP.
#
# Not created here, because no API call can bootstrap them: the OVHcloud
# account, its payment method, the Public Cloud projects, their attachment to a
# vRack and the first API credentials.

terraform {
  required_version = ">= 1.10.0"

  required_providers {
    ovh = {
      source = "ovh/ovh"
      # The version whose schema was read to write this target. The
      # ovh_cloud_* resources are recent: .terraform.lock.hcl is committed.
      version = ">= 2.27.0"
    }
    local = {
      source  = "hashicorp/local"
      version = ">= 2.4.0"
    }
  }

  # G14 - same encryption as Infra/aws/: declared here so that a missing
  # passphrase fails the run instead of writing the state in the clear.
  encryption {
    key_provider "pbkdf2" "state" {
      passphrase = var.state_passphrase
    }

    method "aes_gcm" "state" {
      keys = key_provider.pbkdf2.state
    }

    state {
      method   = method.aes_gcm.state
      enforced = true
    }

    plan {
      method   = method.aes_gcm.state
      enforced = true
    }
  }
}

# Credentials come from the environment (`garage admin set-cloud --provider
# ovh`) or from ~/.ovh.conf, never from this configuration.
provider "ovh" {
  endpoint = "ovh-eu"
}

# E1 - the storage project has its own credentials. Left null, they fall back to
# those above, with a warning (garage.tf).
provider "ovh" {
  alias         = "storage"
  endpoint      = "ovh-eu"
  client_id     = var.garage_client_id
  client_secret = var.garage_client_secret
}

locals {
  compute_name = "${var.name_prefix}-compute"
}

# The handover file (§16.3). It contains no secret.
resource "local_file" "infra_inventory" {
  filename        = "${path.module}/infra-inventory.json"
  file_permission = "0644"
  content         = jsonencode(local.infra_inventory)
}
