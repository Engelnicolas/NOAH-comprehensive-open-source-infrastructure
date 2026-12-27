# SPDX-License-Identifier: AGPL-3.0-or-later
#
# NOAH - Infra/ovh - input variables. Names shared with Infra/aws/ keep the
# same meaning, but node_count defaults to 0: no Garage tier unless asked for.

variable "state_passphrase" {
  description = "Passphrase of the OpenTofu state (G14), supplied by `noah garage infra` from secret domain 3. DELIBERATELY WITHOUT A DEFAULT: its absence must fail the run."
  type        = string
  sensitive   = true

  validation {
    condition     = length(var.state_passphrase) >= 16
    error_message = "The pbkdf2 key provider imposes a 16-character minimum on the state passphrase."
  }
}

variable "project_id" {
  description = "ID of an EXISTING Public Cloud project. Supplied by `garage admin set-cloud --provider ovh --field project_service=...`, or exported as TF_VAR_project_id."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{32}$", var.project_id))
    error_message = "project_id must be the 32-character hexadecimal ID of the Public Cloud project, not its name."
  }
}

variable "operator_cidr" {
  description = "Only IPv4 prefix allowed to reach SSH and the Kubernetes API. The whole Internet is REFUSED (§16.7)."
  type        = string

  validation {
    condition     = can(cidrnetmask(var.operator_cidr)) && !endswith(var.operator_cidr, "/0")
    error_message = "operator_cidr must be an IPv4 prefix such as 203.0.113.7/32, never 0.0.0.0/0."
  }
}

variable "power_state" {
  description = "running | stopped. `stopped` SHELVES the instance (E6): an instance that is only shut off keeps billing in full."
  type        = string
  default     = "running"

  validation {
    condition     = contains(["running", "stopped"], var.power_state)
    error_message = "power_state must be \"running\" or \"stopped\"."
  }
}

variable "compute_ssh_public_key" {
  description = "PUBLIC half of the cluster SSH key. The private half never traverses the state (§16.7, point 4)."
  type        = string
}

variable "mail_enabled" {
  description = "Open the inbound mail ports for Stalwart. Set false with setup gitops --without-stalwart."
  type        = bool
  default     = true
}

variable "use_default_security_group" {
  description = "Fall back to the project's `default` group, OPEN to the Internet, leaving the nftables host firewall alone in front of the node. For a short test while OVHcloud refuses security group changes (SMTPPort25Restricted). Never with real data."
  type        = bool
  default     = false
}

variable "meet_enabled" {
  description = "Open UDP 10000 (media) and TCP 5349 (TURN relay) on the compute node for Jitsi Meet. Set true with setup gitops --with-jitsi."
  type        = bool
  default     = false
}

variable "mail_ptr_domain" {
  description = "Reverse DNS name of the public address, e.g. mail.example.com. Supplied by `noah garage infra` once its A record resolves to the instance; empty leaves the reverse DNS untouched."
  type        = string
  default     = ""
}

variable "region" {
  description = "Public Cloud region. GRA11 (Gravelines), a French region (G17). A new project may have a quota too small for 8 vCPU elsewhere."
  type        = string
  default     = "GRA11"
}

variable "compute_flavor" {
  description = "Flavor name. b3-32: 8 vCPU, 32 GB, 200 GB local disk. b3-16 is the minimum of the host contract (C3)."
  type        = string
  default     = "b3-32"
}

variable "compute_image" {
  description = "Image name. Ubuntu 26.04 only (H9). Read at creation, then ignored: see compute.tf."
  type        = string
  default     = "Ubuntu 26.04"
}

variable "name_prefix" {
  description = "Prefix of the resource names."
  type        = string
  default     = "noah"
}

# --- Garage tier (garage.tf) ------------------------------------------------

variable "node_count" {
  description = "Garage nodes: 0 (none, NO BACKUP), 2 (development) or 3 (production). `noah garage infra` repeats the count already deployed when --node-count is left out."
  type        = number
  default     = 0

  validation {
    condition     = contains([0, 2, 3], var.node_count)
    error_message = "node_count must be 0, 2 or 3: the replication factor derives from it (G8)."
  }
}

variable "garage_project_id" {
  description = "ID of the SECOND Public Cloud project, which holds the Garage nodes and volumes (E1). Same vRack as the first."
  type        = string
  default     = ""

  validation {
    condition     = var.node_count == 0 || (can(regex("^[0-9a-f]{32}$", var.garage_project_id)) && var.garage_project_id != var.project_id)
    error_message = "The Garage tier needs garage_project_id: the 32-character ID of a Public Cloud project OTHER than project_id (E1)."
  }
}

variable "garage_client_id" {
  description = "OAuth2 client of the storage project. Null falls back to the credentials of the compute project, with a warning."
  type        = string
  default     = null
}

variable "garage_client_secret" {
  description = "Secret of garage_client_id, from secret domain 3."
  type        = string
  default     = null
  sensitive   = true
}

variable "garage_ssh_public_key" {
  description = "PUBLIC half of the Garage administration SSH key, a DIFFERENT pair from the cluster's (G20)."
  type        = string
  default     = ""

  validation {
    condition     = var.node_count == 0 || (startswith(trimspace(var.garage_ssh_public_key), "ssh-") && trimspace(var.garage_ssh_public_key) != trimspace(var.compute_ssh_public_key))
    error_message = "The Garage tier needs garage_ssh_public_key, different from the cluster's key."
  }
}

variable "garage_data_size" {
  description = "Data volume of each Garage node, in GB."
  type        = number
  default     = 20
}

variable "garage_flavor" {
  description = "Flavor of the Garage nodes. d2-4: 2 vCPU, 4 GB, for development. Production wants b3-16."
  type        = string
  default     = "d2-4"
}

variable "garage_subnet_cidr" {
  description = "Prefix of the private segment. Emitted as garage_cidr."
  type        = string
  default     = "10.0.2.0/24"

  validation {
    condition     = can(cidrnetmask(var.garage_subnet_cidr)) && try(tonumber(split("/", var.garage_subnet_cidr)[1]), 32) <= 24
    error_message = "garage_subnet_cidr must be an IPv4 prefix of /24 or larger."
  }
}

variable "garage_vlan_id" {
  description = "VLAN shared by the private networks of the two projects. Must be free on the vRack."
  type        = number
  default     = 20
}
