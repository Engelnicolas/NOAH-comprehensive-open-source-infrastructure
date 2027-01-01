# `Infra/` — machine provisioning

Infrastructure as code for the machines NOAH runs on. Engine: **OpenTofu**
(decision G10). Specification: [`Specs/Garage.md`](../../Specs/Garage.md) §16.

```
Infra/
  aws/         ← default target: development, Spot, eu-west-3     (written)
    launch-templates/  ← reference copies of the pre-OpenTofu EC2 launch
                         templates, identifiers replaced by REMPLACER-*;
                         nothing reads them
  baremetal/   ← production A.2: inventory written by hand, no IaC (written)
  ovh/         ← OVHcloud Public Cloud, GRA11: compute node, deployed once; Garage tier, deployed once, without its security group
  scaleway/    ← Europe                                            (not written)
```

`Infra/aws/` came first and alone (§16.8), until it had carried a complete
deployment. `Infra/ovh/` follows, with the Garage tier on request: see
[Using `Infra/ovh/`](#using-infraovh).

---

## What this layer does, and where it stops

| | Owner | Contents |
|---|---|---|
| **Machine lifecycle** | OpenTofu, `Infra/` | instance, disks, network, security groups, public SSH keys, power state |
| **Machine contents** | Ansible, `Ansible/roles/garage-*` | ZFS, the Garage binary, `garage.toml`, cluster formation, TLS proxy |

**No `remote-exec`, no `local-exec` calling `ansible-playbook`.** OpenTofu never
connects over SSH to the machines it creates. The handover is a file, not a
call — which is what makes the `baremetal/` target achievable without a line of
code, and what stops a fourth secret domain from appearing.

Four things the IaC never does (§16.7):

1. **Generate a Garage secret.** No `random_password`, no `tls_private_key`.
   Secrets are born in `_service_generators()` and nowhere else — a secret born
   in OpenTofu lives in the OpenTofu state, i.e. in an undeclared, untested
   fourth domain.
2. **Create provider object storage.** Garage *is* the object tier.
3. **Connect to the machines.**
4. **Hold the private administration SSH key.** OpenTofu publishes the public
   half; the private half stays in secret domain 3.

Two refusals, before any resource is created:

| Input | Verdict |
|---|---|
| `operator_cidr = 0.0.0.0/0` | **refused** — the compute node is the only exposed machine *and* the jump host to the storage tier |
| `node_count` outside {2, 3} | **refused** — G8 moved one layer earlier, so the mistake falls before anything is paid for |
| `state_passphrase` unset | **refused** — no default, so the run fails instead of writing the state in the clear |

---

## The output contract — `infra-inventory.json` (§16.3)

Each target produces **one** file, with a schema identical across targets:

```json
{
  "provider": "aws",
  "egress": "compute-node",
  "compute_node": { "name": "noah-compute-dev", "public_ip": "…", "private_ip": "…" },
  "bastion": "noah-compute-dev",
  "garage_cidr": "10.0.2.0/24",
  "garage_nodes": [
    { "name": "garage-a", "public_ip": null, "private_ip": "…", "zone": "site-a",
      "capacity": "20G",
      "data_device": "/dev/disk/by-id/nvme-Amazon_Elastic_Block_Store_vol0123…" }
  ]
}
```

Rules that are not obvious from the shape:

- **The file contains no secret.** No private key, no `rpc_secret`, no S3
  credential, no provider token. Only public infrastructure facts. That is what
  allows it to sit on disk in the clear, and it is why the contract is a file
  rather than a call: a call would sooner or later have carried a secret. A
  test enforces it (T12), symmetrically with T3.
- **One null field is admitted, never a missing one.** `public_ip: null` on a
  Garage node is a topology decision (G19: they are in a private subnet);
  an absent field would read as an oversight of the generator.
- **`bastion`** names the machine through which the Garage nodes are reached.
  A target that gave each machine a public address would fill `public_ip` and
  set `bastion` to `null`, without changing the contract.
- **`egress`** says how the Garage nodes reach the Internet (E3): `compute-node`
  (AWS, through role `compute-nat`), `managed-gateway` (no target today) or `direct`
  (OVHcloud, physical machines). `garage deploy` picks its first role from it.
- **`garage_cidr`** has no consumer in `Garage.md`. It is produced here because
  this layer creates the subnet, so it is the only one that knows the exact
  prefix. Its consumer is `cilium_sso.md` §6.6, which founds every Garage
  egress rule on it. A prefix entered wider than the real subnet widens the
  cluster's S3 egress rules and **no test sees it**.
- **`data_device` is never a short device name.** On Nitro instances the NVMe
  enumeration order is not guaranteed: `/dev/nvme1n1` may be the root disk, and
  `garage-zfs` would create the pool on it. The deterministic `by-id` path is
  the only safe form; `/dev/vdb` is proscribed for the same reason. OVHcloud
  gives a pattern built on the volume ID, which must match exactly one disk.

---

## Using `Infra/aws/`

Everything below goes through `noah garage infra`, which reads the state
passphrase and the cloud credentials from secret domain 3 and never puts them
in a file:

```bash
python3 noah.py garage admin init          # once: creates Age/garage-admin.txt
python3 noah.py garage admin set-cloud --provider aws --stdin
        # {"access_key_id": "…", "secret_access_key": "…"}, then Ctrl-D
python3 noah.py garage infra init
python3 noah.py garage infra plan  --operator-cidr 203.0.113.4/32
python3 noah.py garage infra apply --operator-cidr 203.0.113.4/32
```

The wrapper supplies the two SSH public keys: `~/.ssh/id_ed25519.pub` for the cluster,
the one of the Garage store for the storage nodes. An exported
`TF_VAR_compute_ssh_public_key` wins: use it on machines created with another key, or
the plan replaces them.

When no credentials were filed with `garage admin set-cloud`, the AWS provider
falls back to the standard credential chain (`AWS_PROFILE`, `aws login`, …).

**Mail.** `mail_enabled` opens 25/465/587/143/993 on the compute node for
Stalwart (on; set it false when Stalwart is left out), and
`mail_ptr_domain` sets the reverse DNS of the Elastic IP (empty by default) —
see the Deployment Guide, *Mail prerequisites*.

**Video.** `meet_enabled` (off) opens UDP 10000 and TCP 5349 for Jitsi Meet, with
`setup gitops --with-jitsi` or `--profile full`.

**Resource descriptions must stay in the EC2 character set**
(`a-zA-Z0-9. _-:/()#,@[]+=&;{}!$*`). An em dash or a `§` in a security group
rule description makes `apply` fail half-way with `InvalidParameterValue`.

Raw `tofu` works too, provided the passphrase is exported by hand:

```bash
export TF_VAR_state_passphrase="$(python3 noah.py garage admin show --field tofu_state_passphrase)"
cd Infra/aws && tofu init && tofu plan -var operator_cidr=203.0.113.4/32
```

### `power_state` — the daily lever

**Stopping the instances is not enough.** Most of the monthly cost runs with
the machines off:

| Item | Billed when | Order of magnitude |
|---|---|---|
| Spot instances | **only while running** | ~0.12 $/h for all three |
| **gp3 EBS volumes** | **always, stopped machines included** | ~30 $/month, incompressible (~15 $ of it for the 200 GB disk of the compute node) |
| **Public IPv4** | **always**, attached or not | 1 Elastic IP → ~3.65 $/month |

A platform left in place "just in case" costs **~34 $/month doing nothing** —
roughly 200 $ over the six-month window, without a machine having run. For a
short trial with little data, export `TF_VAR_compute_root_volume_size=80` before the
first `apply` (a disk can grow later, never shrink). These are orders of magnitude to be confirmed on the
account before any budget arbitration; check the real Spot prices with
`aws ec2 describe-spot-price-history --instance-types m6a.2xlarge t3a.medium
--product-descriptions Linux/UNIX --start-time <now>`.

```bash
python3 noah.py garage infra power stopped    # tofu apply -var power_state=stopped
python3 noah.py garage infra power running
```

If AWS has stopped an instance and the configuration asks for `running`, the
next apply attempts a start that may fail for want of capacity. That is
expected, and informative: it signals a shortage on the chosen instance type,
not a platform failure.

### Recovering after `tofu destroy`

`destroy` is the end-of-campaign lever, and it is **safe because everything is
reconstructible** — the topology comes from `Infra/`, the configuration from
the Ansible roles, and the S3 credentials from the canonical store via
`garage key import` (§6.2, G2). It is §6.2 that makes `destroy` acceptable:
without it, destroying the nodes would lose secrets that cannot be read back.

```bash
python3 noah.py garage infra destroy
# … later, same credentials, same buckets:
python3 noah.py garage infra apply --operator-cidr <cidr>
python3 noah.py garage deploy   --from-infra Infra/aws/infra-inventory.json
python3 noah.py garage provision --from-infra Infra/aws/infra-inventory.json
```

**Check afterwards that no Spot request survived:**

```bash
aws ec2 describe-spot-instance-requests \
    --filters Name=state,Values=open,active --region eu-west-3
```

It must return nothing. A `persistent` Spot request outlives the destruction of
its instance; if it is not cancelled it relaunches an instance **outside the
state** that bills until somebody notices. The provider cancels it from version
**5.86.0** onward (issue #38142, PR #41206) — which is why `required_providers`
pins `aws >= 5.86.0` and why `.terraform.lock.hcl` must be committed. Below
that floor, `tofu destroy` reports success and leaks money in silence.

The provider cancels only the requests of instances **still in the state**. An
instance terminated from the console before `destroy` is dropped from the state
at refresh: its persistent request stays open and AWS relaunches it (seen on
6 December 2026). Destroy through OpenTofu only, and cancel any survivor by hand.

### Bootstrap order — the step that does not show

The Garage nodes are in a **private subnet**: they have **no egress at all**
until the compute node routes for them. Installing ZFS, downloading the Garage
binary, fetching Ubuntu packages — all of it fails until then, and it fails by
**hanging**, not by refusing.

```
1. tofu apply                       machines exist
2. noah garage nat                  ip_forward + masquerading on the compute node
3. noah garage deploy               ZFS, install, config, cluster
4. noah garage provision            layout, buckets, keys
```

Step 2 is a **bootstrap prerequisite**, not a day-2 operation. It also has a
dependency nobody guesses: **`bpf.masquerade` must stay `false` on the Cilium
side** (`cilium_sso.md` N9). eBPF host routing bypasses netfilter in the host
namespace; enabling it would stop the masquerading rule from running and cut
the Garage nodes' egress **with no message at all**. It is an ordinary
performance setting — exactly the kind of change made without relating it to a
storage specification.

On physical machines step 2 is moot and is skipped.

---

## Using `Infra/ovh/`

Creates three things in an **existing** Public Cloud project: a security group,
the SSH key and the instance (`b3-32`, Ubuntu 26.04, GRA11). Without the
[Garage tier](#garage-tier-on-ovhcloud) there is **no backup**: do not present
it as production.

By hand beforehand: the OVHcloud account, a payment method, the Public Cloud
project and API credentials. File an OAuth2 service account in secret domain 3:

```bash
python3 noah.py garage admin set-cloud --provider ovh \
        --field client_id=… --field client_secret=… --field project_service=<project id>
```

Without it, the provider reads `~/.ovh.conf`, and the project is given by
`export TF_VAR_project_id=<project id>`. Then:

```bash
python3 noah.py garage infra init  --target ovh
python3 noah.py garage infra plan  --target ovh --operator-cidr 203.0.113.4/32
python3 noah.py garage infra apply --target ovh --operator-cidr 203.0.113.4/32
```

- **The `default` group of the project is neither used nor changed.** It accepts
  all inbound traffic; any other instance of the project still gets it.
- **Do not remove `ignore_changes = [image_id]`**: a new image ID rebuilds the
  instance and wipes its disk.
- **`power stopped` shelves the instance** (E6): one that is only shut off bills
  in full. The disk moves to a snapshot, which is billed. Not tried yet.
- **`destroy` deletes every SSH key named `noah-compute`** in the project.
- **Reverse DNS**: `mail.<domain>` is set by the first `apply` run after its A
  record resolves to the instance (OVHcloud refuses it earlier).
- **Have OVHcloud support lift the port 25 restriction BEFORE the first apply**,
  even without mail: while a project carries it, the API refuses every security
  group change (`SMTPPort25Restricted`, 403, seen on 27 December 2026).
  For a short test without waiting, `export TF_VAR_use_default_security_group=true`
  uses the project's open `default` group: the firewall of each machine is then
  the only filter, and SSH on the compute node is exposed until the bootstrap
  installs it. Unset it and apply again once the restriction is lifted.
- **`destroy` releases the public address for good**; `power stopped` keeps it.
- `operator_cidr` is IPv4 only, like the host firewall.

### Garage tier on OVHcloud

**Deployed once, on 1 January 2027, added to a running cluster and without its
security group** (port 25 restriction). Tests with mocked providers:
`tofu -chdir=Infra/ovh test`. A first `garage infra apply --target ovh` creates it together with the
cluster's machine, in the same project: two Garage instances (`d2-4`), one
encrypted volume each, a private network and a security group. `--node-count 3`
for production, `--node-count 0` to leave it out.

By hand beforehand: attach the project to a vRack.

```bash
python3 noah.py garage infra apply --target ovh --operator-cidr 203.0.113.4/32
python3 noah.py garage deploy    --from-infra Infra/ovh/infra-inventory.json
python3 noah.py garage provision --from-infra Infra/ovh/infra-inventory.json
```

- **One project, one API key**: whoever holds it, or an incident on the account,
  takes the cluster and its backups together (`DESIGN.md` H12).
- **The Garage nodes have a public address**, for their way out only. Nothing comes
  in from the Internet; SSH and S3 come from the compute node. Two filters say so:
  the security group, and an nftables table that cloud-init loads at every boot,
  before SSH listens (`garage-firewall.yaml.tftpl`). With
  `TF_VAR_use_default_security_group` only the second is left. `garage deploy`
  refuses a node without it.
- **Adding it to a running cluster**: give `--node-count 2` once.
  **Read the plan**: `ovh_cloud_instance.compute` must be *updated in-place*. If
  it says *replaced*, stop: that would erase the cluster. The reverse DNS of the
  mail server is re-created, with the same value.
- Later commands repeat the deployed node count on their own. `--node-count 0`
  removes the tier **and its data**.
- No `garage nat` here. `garage deploy` configures the private interface of the
  compute node (role `compute-private-nic`), without touching the public one.
- Garage alone backs nothing up: `setup gitops`, run after `garage provision`,
  enables the daily backups.

---

## Files kept out of Git

`.gitignore` covers `Infra/**/*.tfstate*`, `Infra/**/.terraform/`,
`Infra/**/*.tfvars` and `Infra/**/infra-inventory.json`. The state is encrypted
(G14) but has no business in the repository, and a `tfvars` would carry the
operator's CIDR. `.terraform.lock.hcl` **is** committed — it is what pins the
provider version floor.
