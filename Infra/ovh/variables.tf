# SPDX-License-Identifier: AGPL-3.0-or-later
#
# NOAH - Infra/ovh - input variables. Names shared with Infra/aws/ keep the
# same meaning. node_count and garage_data_size are absent: no Garage tier yet.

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
