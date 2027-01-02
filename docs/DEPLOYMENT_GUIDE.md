# NOAH Deployment Guide

**Version 0.9.0.** From nothing to a running platform. For day-2 work (GitOps
changes, secrets, SSO, Garage, mail, recovery) see the [Operations Guide](OPERATIONS_GUIDE.md).

<p align="center">
  <img src="images/deployment-flow.svg" alt="Once: setup initialize and garage admin init. Storage tier, cloud target only: 1 garage infra apply, 2 garage nat, 3 garage deploy and provision. Cluster, every target: 4 setup gitops and git push, 5 cluster bootstrap, 6 cluster verify." width="100%">
</p>

## Contents

1. [Three targets](#three-targets)
2. [Requirements](#requirements)
3. [Choose a profile](#choose-a-profile)
4. [Guided installation](#guided-installation)
5. [Prepare the workstation](#prepare-the-workstation)
6. [Storage tier on AWS (steps 1 to 3)](#storage-tier-on-aws-steps-1-to-3)
7. [A host outside AWS](#a-host-outside-aws)
8. [Cluster (steps 4 to 6)](#cluster-steps-4-to-6)
9. [DNS configuration](#dns-configuration)
10. [Accessing services](#accessing-services)
11. [Mail prerequisites (Stalwart)](#mail-prerequisites-stalwart)
12. [Tearing down](#tearing-down)
13. [Troubleshooting](#troubleshooting)
14. [Validation checklist](#validation-checklist)

---

## Three targets

NOAH installs on a host that meets a contract ([Host contract](#host-contract)), not at a
provider. AWS, an OVHcloud instance and a physical machine are three ways to get one.

| | AWS | OVHcloud Public Cloud instance | Physical machine (or OVH dedicated server) |
|---|---|---|---|
| Machines | created by OpenTofu (`Infra/aws/`): one compute node, two Garage nodes in a private subnet, one Elastic IP | created by OpenTofu (`Infra/ovh/`): one instance, two Garage nodes | yours; for Garage, write `Infra/baremetal/infra-inventory.json` by hand |
| Filtering | the security group | the security group **and** the `host-firewall` role (nftables), on by default | `host-firewall` role, on by default |
| Steps | 1 to 6 | [host preparation](#a-host-outside-aws), then 4 to 6 | [host preparation](#a-host-outside-aws), then 4 to 6 |
| Status | validated end to end on 15 November and 5 December 2026 (eu-west-3) | deployed end to end on 27 December 2026 (GRA11), without its own security group nor outbound mail | **code ready, not yet validated on a real machine** |

A target is announced as supported only once it passes the acceptance criteria of the
specification (`Specs/hebergement-ovh-baremetal.md` §10). The OVHcloud facts this guide
relies on are marked *unverified* until a first installation checks them.

**Without a Garage tier and [backups enabled](OPERATIONS_GUIDE.md#backups), there is no backup at all**: the data of Authentik,
Nextcloud and Stalwart lives once, on the machine's disk. Do not present such an
installation as production.

**Run every command from the repository root and from the operator workstation**, not
from the compute node: the workstation is the only machine allowed to hold the Garage
administration key (see [Secrets](OPERATIONS_GUIDE.md#secrets)).

---

## Requirements

**Compute node**

| | Minimum | Recommended |
|---|---|---|
| CPU | 4 cores | 8 cores (AWS: `m6a.2xlarge`) |
| RAM | **16 GB** | **32 GB** |
| Disk | 250 GB NVMe | 2 × 500 GB NVMe, mirrored |

- Ubuntu Server 26.04 LTS is the reference. The Ansible roles use `apt` only, so the
  nodes must be Debian-family; RHEL-family systems are not supported.
- Kernel 5.10+ (Cilium eBPF). NVMe or SSD for `/var/lib/rancher/k3s`: etcd is
  write-heavy.
- **16 GB is the floor.** Authentik alone (server, worker, Redis) takes about 2 GB before
  Nextcloud, its database, Cilium, Hubble and the ingress controller.
- Multi-node: latency < 10 ms between servers. Extra servers give etcd quorum and
  scheduling capacity, **not high availability**; see
  [On availability](../README.md#on-availability).

**Garage nodes** (if you run the storage tier): 2 vCPU, 4 GB RAM, one dedicated data
disk (two, mirrored, in production), GA kernel (never HWE: ZFS must keep up with it).

**Workstation**

- Python 3.12+ (required by the pinned `ansible-core`).
- `kubectl`, `flux`, `age`, `sops`, and `tofu` (OpenTofu ≥ 1.10) for the AWS target.
  Ansible comes from the venv.
- `setup initialize` installs the system tools with **`apt` only**. On any other
  workstation (Fedora, macOS…) it warns and continues: install the binaries yourself
  (user-space copies in `~/.local/bin` are enough), then run
  `setup initialize --skip-deps`. Or use the [container](#in-a-container), which has them all.

**Accounts and tokens**

- A domain on **Cloudflare** and an API token with `Zone → DNS → Edit` and
  `Zone → Zone → Read` on that zone only. Never a Global API key.
- A **GitHub** token (`repo` scope) so NOAH can register Flux's read-only deploy key.
  `gh auth token` works.
- For the AWS target, **AWS credentials**: `aws login` (short-lived, preferred) or
  `noah garage admin set-cloud`, which files keys in the Garage administration store.

---

## Choose a profile

| | `--profile minimal` | `--profile full` |
|---|---|---|
| Network: Cilium, Hubble, Traefik, cert-manager, external-dns | yes | yes |
| Identity: Authentik, Headlamp | yes | yes |
| CrowdSec and its WAF, in observation | yes | yes |
| Nextcloud, Stalwart (mail), Jitsi (video) | no | yes |

Adjust either one with `--with-<app>` or `--without-<app>`: `--profile minimal
--with-nextcloud`, for example. Decide **before step 1**, because the machine's ports follow:

| Application | Ports, before `garage infra apply` |
|---|---|
| Stalwart | open by default; `export TF_VAR_mail_enabled=false` when left out |
| Jitsi | closed by default; `export TF_VAR_meet_enabled=true` when deployed |

- `--without-crowdsec` leaves out CrowdSec **and** its WAF, in either profile; `--with-crowdsec`
  puts both back. They raise alerts and ban nobody until you decide so. They ran on
  OVHcloud on 1 January 2027, in observation; blocking is not fully checked yet:
  [CrowdSec](OPERATIONS_GUIDE.md#crowdsec). If `cluster verify` shows the
  `infrastructure` stage stuck on them, leave them out and push.
- The choice is kept: a later `setup gitops` without these options changes nothing.
- **Nextcloud and Stalwart cannot be left out once the cluster is deployed**: `setup gitops`
  refuses, because Flux would delete their data. The choice opens again after
  `cluster destroy` or `garage infra destroy`. A machine deleted from the provider's console
  still counts as deployed: run `cluster destroy` to clear it.
- Without Stalwart, Authentik and Nextcloud send no email (password recovery,
  notifications) until another SMTP server is set.

---

## Guided installation

`noah.py web` and `noah.py install` run steps 1 to 6 below for you, on OVHcloud, on AWS or
on a server you already have. They add nothing of their own: each step is a command of
this guide, printed in the log.

> **No complete run yet.** The first real one, on OVHcloud on 1 January 2027, stopped three
> times and was finished from the terminal. The causes are fixed, not yet confirmed on new
> machines, and it has not been run on AWS. Read the plan before you approve it.

```bash
python3 noah.py setup initialize    # once: tools and Python environment
python3 noah.py web                 # prints an address that works once
```

- The page listens on `127.0.0.1` only, and there is no option to change that. From
  another machine: `ssh -L 8686:127.0.0.1:8686 <user>@<machine>`, then the same address.
- **Before anything is created**, NOAH checks what already made a deployment fail: pushes
  to your repository, records left in the Cloudflare zone, your public address, the OVHcloud
  credentials and project, the token for Flux's key, port 25 at OVHcloud (your word: there
  is no known way to read it).
- The review shows the machines of the saved OpenTofu plan. What you approve is that
  plan, not a new one. NOAH does not know its price.
- An installation goes on when the page is closed or the web server stopped, not when the
  machine is. After a failure, start again: successful steps are not repeated.
- **Stop** interrupts the current command once and waits. OpenTofu needs that time to
  record what it has just created and what you are being billed for.
- The GitHub token stays in the memory of the server. Everything else is encrypted in the
  stores of [Secrets](OPERATIONS_GUIDE.md#secrets).
- At OVHcloud, the reverse DNS of the mail server needs a second `garage infra apply` once
  `mail.<domain>` resolves. The last screen gives the command.

In the terminal, `noah.py install` asks the same questions and keeps the answers in
`.noah/answers.json`. To answer in advance:

```json
{"target": "ovh", "domain": "example.com", "operator_cidr": "203.0.113.7/32",
 "garage_nodes": 2, "port25_lifted": true,
 "nextcloud": true, "stalwart": true, "jitsi": false, "crowdsec": true}
```

```bash
export GITHUB_TOKEN=<token>
python3 noah.py install --answers answers.json --prepare   # checks and plan, creates nothing
python3 noah.py install                                    # shows the plan, asks, installs
```

`target` is `ovh`, `aws` or `existing`; the last one needs `node` and `node_ip`, and
accepts `ssh_user` and `ssh_key`. `--yes` skips the question before creating the machines.

### In a container

`container/noah` runs any NOAH command in an image that holds every tool at a fixed
version. It replaces `setup initialize` on Linux distributions without `apt`:

```bash
container/noah web                  # builds the image the first time (about 1.4 GB)
container/noah cluster verify       # any other command
```

- It needs Podman (without root) or Docker, on **Linux**. macOS and Windows are untried:
  there the container has its own network, and the page would not be reachable.
- The repository is mounted, not copied: keys, state and logs stay where they were, and
  `noah.py` can be used on the same clone outside the container.
- It sees the repository, `~/.ssh`, and when they exist `~/.gitconfig`, `~/.ovh.conf`,
  `~/.aws` and your SSH agent. Nothing else of your files, and no privilege on the machine.
- `git push` must work with SSH or `~/.git-credentials`: credential helpers such as `gh`
  are not in the image.
- **Closing the page or the terminal does not stop an installation**: the container waits
  for it. `container/noah web` again gives the address back. `podman stop` waits up to an
  hour; `podman kill` does not wait and can leave machines billed outside the state.

### On an administration machine

For an installation that does not depend on your laptop staying on, run NOAH on a small
machine of its own.

1. **A Linux machine**, 2 GB of memory and 10 GB of disk, with a fixed public address. Not
   a node of the platform, nor in the same provider account if you can: it holds the keys
   that can delete it. Encrypt its disk, and open SSH only, by key.
2. Install `git` and `podman`, then, as an ordinary user:
   ```bash
   ssh-keygen -t ed25519                     # this machine's key: allow it to push to your repository
   git config --global user.name  "<name>"
   git config --global user.email "<email>"
   git clone git@github.com:<you>/<your-repository>.git noah && cd noah
   container/noah web
   ```
3. **From your own computer**: `ssh -L 8686:127.0.0.1:8686 <user>@<machine>`, then open the
   address printed in step 2.
4. The operator address asked by the installer is **that machine's**, not yours.
5. [Copy the keys](OPERATIONS_GUIDE.md#disaster-recovery) off it as well: losing this
   machine without a copy means losing the platform.

---

## Prepare the workstation

```bash
python3 noah.py setup initialize     # venv, dependencies, Age key, SOPS config, DNS wizard
python3 noah.py garage admin init    # second Age identity + Garage administration secrets
python3 noah.py setup doctor         # check the result
```

`setup initialize` creates `.venv/`, generates `Age/keys.txt`, writes `.sops.yaml` and
runs the interactive Cloudflare wizard, which files the token in the canonical store.
Skipped the wizard (`--skip-dns-wizard`)? File the token afterwards:

```bash
python3 Scripts/security/set_cloudflare_token.py --stdin    # paste the token, then Ctrl-D
```

`garage admin init` creates `Age/garage-admin.txt` and `Secrets/garage-admin.enc.yaml`
(node SSH key, `rpc_secret`, admin token, owner S3 key, OpenTofu state passphrase).
**Back up both identities offline, on separate media**, before going further.

> **`setup reset` changes the Age key.** Anything encrypted with the old key can no
> longer be decrypted. Re-run `setup gitops` afterwards.

---

## Storage tier on AWS (steps 1 to 3)

Skip this section on an existing host. Background, costs and the inventory contract:
[`Infra/README.md`](../Infra/README.md).

### Step 1: machines

```bash
python3 noah.py garage infra init
python3 noah.py garage infra plan  --operator-cidr <your-ip>/32
python3 noah.py garage infra apply --operator-cidr <your-ip>/32
```

- The wrapper supplies the state passphrase, any credentials filed with `set-cloud`, and
  the two SSH public keys: `~/.ssh/id_ed25519.pub` for the compute node, the one of the
  Garage store for the storage nodes. To use another, export
  `TF_VAR_compute_ssh_public_key`. **On machines that already exist, it must be the key
  they were created with**: read the plan before accepting it.
- `plan --out <file>` saves the plan (encrypted), and `apply --plan <file>` applies
  exactly that one.
- `--operator-cidr` is the only address allowed to reach SSH and the Kubernetes API.
  `0.0.0.0/0` is refused.
- The result is `Infra/aws/infra-inventory.json`: the compute node's public IP, the
  Garage nodes' private IPs and data disks. It contains no secret.
- The mail ports (25, 465, 587, 143, 993) open by default, for Stalwart. Leaving mail
  out? Add `TF_VAR_mail_enabled=false` now, see
  [Mail prerequisites](#mail-prerequisites-stalwart).

### Step 2: egress for the private subnet

```bash
python3 noah.py garage nat --from-infra Infra/aws/infra-inventory.json
```

The Garage nodes have no public address and **no egress at all** until the compute
node routes for them. Skip this and step 3 hangs instead of failing.

### Step 3: Garage

```bash
python3 noah.py garage deploy    --from-infra Infra/aws/infra-inventory.json --domain your-domain.com
python3 noah.py garage provision --from-infra Infra/aws/infra-inventory.json
python3 noah.py garage status    --from-infra Infra/aws/infra-inventory.json
```

`deploy` installs ZFS, the Garage binary, its configuration and the TLS proxy, then forms
the cluster (replication factor derived from the node count). `provision` creates the
buckets and imports one S3 key per bucket, generated in the canonical store first.
Both are idempotent. The S3 credentials reach the cluster with the other secrets at
step 5.

---

## A host outside AWS

### Host contract

`cluster preflight` checks each line over SSH, without changing anything, and
`cluster bootstrap` runs it first (`--skip-preflight` to bypass it).

| # | Requirement | Checked by the preflight |
|---|---|---|
| C1 | Ubuntu Server 26.04 LTS, x86-64 | blocking |
| C2 | Kernel 5.10 or later | blocking |
| C3 | 4 cores and 16 GB minimum; 8 and 32 recommended | blocking under the minimum |
| C4 | SSD or NVMe, 250 GB recommended | advisory (the cloud targets have 200 GB; virtual disks misreport their type) |
| C5 | Key-based SSH for a user with passwordless `sudo` | blocking |
| C6 | A **fixed** public IPv4 address, in one of the topologies below | informative |
| C7 | Inbound TCP 80 and 443 from the Internet; 25, 465, 587, 143, 993 with Stalwart | not verifiable before install: `cluster verify` checks it afterwards |
| C8 | Inbound TCP 22 and 6443 from the workstation | by the SSH connection itself |
| C9 | Outbound to `github.com:22`, Let's Encrypt and Cloudflare on 443; TCP 25 if Stalwart sends | blocking (25: advisory) |
| C10 | No host network inside `10.42.0.0/16` (pods) or `10.43.0.0/16` (Services) | blocking |
| C11 | Nothing listening on 80, 443 or 6443; no K3s, no Docker. The K3s of an interrupted bootstrap is accepted when this workstation started it | blocking |
| C12 | Clock synchronised (NTP), within 90 seconds | blocking |

C5 is a requirement, not a starting point: the bootstrap hardens sshd on every target
(DESIGN.md H10) and from then on refuses passwords, root logins and agent forwarding.
Bootstrap as the sudo user, never as `root`, or the role stops before changing anything.

```bash
python3 noah.py cluster preflight --node <address> --node-ip <public address> [--ssh-user ubuntu]
```

### Public address topologies

| Topology | Where | `--node-ip` (published in DNS) | Node address in K3s |
|---|---|---|---|
| **A**, address on the interface | OVHcloud instance, dedicated server | the interface address | the same |
| **B**, 1:1 NAT | AWS (Elastic IP) | the public address | the private address |
| **C**, port forwarding | physical machine behind a router | the router's public address | the LAN address |

The address must be **fixed**: `NODE_PUBLIC_IP` is frozen in `cluster-vars` at bootstrap
and external-dns publishes it. **A residential connection with a dynamic address is not
supported.** Topology C also needs the router to forward 80 and 443 (and the mail ports)
to the machine, and the workstation to reach 22 and 6443 from the LAN or through a
forward restricted to its address.

### Host firewall

Two layers filter what reaches the node. The **Cilium host firewall** runs on every
target, in GitOps, once Flux has converged (see the
[operations guide](OPERATIONS_GUIDE.md#cilium-host-policies)). The **nftables role**
below closes the node during the bootstrap window, before Cilium exists.

On AWS the security group closes everything but 22, 6443, 80 and 443. Elsewhere nothing
does: the API server, the kubelet and etcd would listen on the Internet from the end of
the bootstrap. `cluster bootstrap` therefore runs the `host-firewall` role **before K3s**
on every target but AWS:

- a dedicated nftables table, `inet noah_host`, dropping input by default;
- 22 and 6443 from `--operator-cidr` only (required; `0.0.0.0/0` is refused);
- 80, 443, and the mail ports when Stalwart is enabled, from everywhere;
- a rollback timer: the new rules are removed after two minutes unless a **new** SSH
  connection gets through. A wrong `--operator-cidr` costs two minutes, not the machine.

`--no-host-firewall` turns it off when another firewall already filters the host;
`--force-host-firewall` installs it over an active `ufw` or `firewalld`. The table does
**not** filter `hostPort` or `NodePort` traffic, which Cilium handles before netfilter:
NOAH declares no `NodePort` or `LoadBalancer` Service, and a test guards it.

### OVHcloud Public Cloud instance

0. **Ask OVHcloud support to lift the outbound port 25 restriction of the project.** While
   it is in place, the API refuses to create a security group and step 1 stops with
   `SMTPPort25Restricted`. Test-only way around, with an open group:
   [`Infra/README.md`](../Infra/README.md#using-infraovh).
1. **Create the machines**, the cluster's and two for Garage, with OpenTofu, in an existing Public Cloud project (billed by
   OVHcloud; credentials and details in
   [`Infra/README.md`](../Infra/README.md#using-infraovh)):

   ```bash
   python3 noah.py garage infra init  --target ovh
   python3 noah.py garage infra apply --target ovh --operator-cidr <your-ip>/32
   python3 noah.py garage deploy    --from-infra Infra/ovh/infra-inventory.json
   python3 noah.py garage provision --from-infra Infra/ovh/infra-inventory.json
   ```

   The project must be attached to a vRack. Without Garage, and so **without backups**:
   `--node-count 0`, and skip the last two commands. Leaving mail out? `export TF_VAR_mail_enabled=false` first.
2. **By hand instead?** Attach a security group with the same openings as the host
   firewall: the project's `default` group accepts all inbound traffic.
3. **Note the public address** (output `compute_public_ip`): it is both `--node` and
   `--node-ip`. Pass it to `setup gitops --node-ip` too: only the AWS inventory is read
   automatically.
4. **Do not attach another private network** whose prefix overlaps C10.
5. `python3 noah.py cluster preflight --node <ip> --node-ip <ip>`
6. Steps 4 to 6 below, with
   `cluster bootstrap --node <ip> --operator-cidr <your-ip>/32`.

### Physical machine

1. **Install Ubuntu Server 26.04** with a passwordless-`sudo` user and your SSH key. Two
   mirrored disks are recommended.
2. **Pick the topology**: A if the machine carries a public address, C behind a router;
   in case C, set up the port forwards above.
3. `cluster preflight`, then steps 4 to 6 with `--operator-cidr`.

A perimeter firewall in front of the machine stays recommended. It protects the segment,
not the node from its own LAN: it does not replace the host firewall.

Certificates use DNS-01, which needs no inbound connection: they are issued even before
80 and 443 are reachable, so topology C can be brought up step by step.

---

## Cluster (steps 4 to 6)

### Step 4: GitOps tree

```bash
python3 noah.py setup gitops --domain your-domain.com --node-ip <node-public-ip> --profile full   # or minimal
python3 noah.py setup publish    # shows the changes, commits gitops/ only, pushes main
```

`setup gitops` records the domain and the node's public IP in the canonical store and
prepares `gitops/`. `${DOMAIN}` and `${NODE_PUBLIC_IP}` stay placeholders in Git: Flux
substitutes them at apply time from the `cluster-vars` ConfigMap seeded at bootstrap.
On AWS, omit `--node-ip`: while `Infra/aws/infra-inventory.json` exists, `setup gitops`
takes `compute_node.public_ip` from it and refuses a different `--node-ip`. Every
`garage infra apply` after a `destroy` allocates a new Elastic IP, and the canonical
store still holds the old, released one. On an existing host, `--node-ip` can be
omitted on later runs (the recorded value is reused). For `--profile`, see
[Choose a profile](#choose-a-profile).

Application secrets are **not** written into `gitops/`; they are delivered at step 5.
Flux reads the pushed repository, so the commit must be on the branch it tracks.

> **Testing a branch other than `main`?** `cluster bootstrap --flux-branch <branch>`
> moves the `flux-system` source only. `clusters/production/noah-source.yaml`, which
> serves `gitops/`, hardcodes `branch: main`: change it on the branch too, and revert
> that commit (and the one `flux bootstrap` adds to `gotk-sync.yaml`) before merging.

### Step 5: bootstrap the cluster

```bash
GITHUB_TOKEN=<token> python3 noah.py cluster bootstrap --operator-cidr <your-ip>/32
```

Installs K3s (embedded etcd), a first Cilium pass, the kubeconfig, FluxCD pointed at
`clusters/production/`, then applies the application secrets out of band. Defaults:

- **`--operator-cidr`** (required, every target): the only source allowed to reach SSH
  and the Kubernetes API. It is seeded into `cluster-vars` for the Cilium host policy,
  and used by the nftables host firewall outside AWS. `0.0.0.0/0` is refused.
- **`--node`**: the IP recorded at step 4. When NOAH runs *on* the node itself, pass
  `--node 127.0.0.1`: in topology B (AWS) a host cannot reach its own public address.
  On AWS, bootstrap stops if the recorded IP is not the one in
  `Infra/aws/infra-inventory.json`: re-run step 4, or DNS would point at a released
  address.
- **Host contract**: `cluster preflight` runs first and stops the bootstrap on a blocking
  failure. `--skip-preflight` bypasses it, e.g. to re-bootstrap over an existing K3s.
- **nftables host firewall**: on by default outside AWS, off on AWS (the security group
  filters). See [Host firewall](#host-firewall).
- **`--domain`**: the recorded domain. **`--flux-repo`**: this repository's `origin`
  remote, which is what Flux must track. **`--flux-branch`**: `main`.
- **`$GITHUB_TOKEN` / `$GIT_TOKEN`** (or `--git-token`) registers the read-only deploy
  key on GitHub, GitLab or Gitea. Without it, NOAH prints the key and waits.
- **`--ssh-user` / `--ssh-key`**: `ubuntu` and your default key.
- **Multi-node:** `--multi-node --nodes a,b,c` (three or more, odd).

From a remote workstation, which is the normal case on AWS, the kubeconfig is written
encrypted to `Kube/noah-cluster.enc.yaml` and targets the address you bootstrapped
through:

```bash
sops -d Kube/noah-cluster.enc.yaml > ~/.kube/config
```

### Step 6: wait for convergence

```bash
python3 noah.py cluster verify          # waits for Flux, then probes the public URLs
python3 noah.py password show-password  # Authentik admin: akadmin
```

Flux reconciles in four ordered stages, about 15 to 45 minutes in all:

| Stage | Kustomization | Contents |
|---|---|---|
| 1 | `infrastructure` | Cilium (full configuration), Traefik, cert-manager, external-dns, CoreDNS |
| 2 | `cert-manager-issuers` | Let's Encrypt production and staging issuers |
| 3 | `apps` | Authentik, Headlamp, Cilium GUI forward-auth, their OIDC clients |
| 4 | `apps-extra` | Nextcloud, plus Stalwart when opted in |
| 5 | `network-policies` | Network baseline: default-deny and explicit allows, and the Cilium host policies (traffic to the node itself), all enforced (see the [operations guide](OPERATIONS_GUIDE.md#network-baseline)) |

Watch it with `watch kubectl get kustomization,helmrelease -A` or
`python3 noah.py flux logs -f`.

---

## DNS configuration

Configure DNS **before** bootstrap so external-dns can publish records as soon as the
ingresses exist.

### Option A: automatic (Cloudflare)

external-dns watches Ingress and DNSEndpoint resources and writes the A, MX and TXT
records in Cloudflare. The token comes from the canonical store (wizard or
`set_cloudflare_token.py`, see [Prepare the workstation](#prepare-the-workstation)).

```bash
kubectl logs -n external-dns -l app.kubernetes.io/name=external-dns
dig +short auth.your-domain.com
```

> [!WARNING]
> **DNS policy is `sync`, and it deletes.** external-dns runs with `policy: sync` and
> `txtOwnerId: noah`, both set in `gitops/infrastructure/external-dns/helmrelease.yaml`.
> It removes the records it owns once the matching Ingress or DNSEndpoint disappears.
> Because the owner ID is the same constant everywhere, **two NOAH clusters on one
> Cloudflare zone delete each other's records.** One zone per deployment, or change
> `txtOwnerId` first.

### Option B: manual DNS

Create A records pointing at the node's public IP, TTL 300: `auth`, `headlamp`,
`cilium`, `nextcloud`, and `mail` if Stalwart is enabled. With manual DNS the mail
MX/SPF/DKIM/DMARC records are yours to create too; the DKIM value is in
`kubectl -n flux-system get secret stalwart-dns-vars -o jsonpath='{.data.DKIM_TXT_VALUE}' | base64 -d`.

### Option C: local testing (`/etc/hosts`)

```bash
echo "<node-ip> auth.your-domain.com headlamp.your-domain.com cilium.your-domain.com" | sudo tee -a /etc/hosts
```

Let's Encrypt cannot validate names that only exist in `/etc/hosts`: expect certificate
errors.

---

## Accessing services

| Service | URL | Sign-in |
|---|---|---|
| Authentik | `https://auth.your-domain.com` | `akadmin` + `password show-password` |
| Headlamp | `https://headlamp.your-domain.com` | "Sign in with OIDC" → Authentik |
| Cilium GUI (Hubble UI) | `https://cilium.your-domain.com` | Authentik forward-auth |
| Nextcloud | `https://nextcloud.your-domain.com` | "Log in with Authentik", or local `admin` |
| Stalwart | `https://mail.your-domain.com/account/` | your Authentik email → Authentik |
| Stalwart console | `https://mail.your-domain.com/admin/` | Authentik, or break-glass `admin` (`secrets canonical --show`, service `stalwart`) |
| Jitsi Meet | `https://meet.your-domain.com/<room>` | Authentik to organise; guests need no account |

The OIDC clients (Headlamp, Nextcloud, Stalwart) and the Hubble and Jitsi forward-auth proxies are
**provisioned automatically** in Authentik during reconciliation. The Authentik admin's
email is `akadmin@your-domain.com`.

With Stalwart, `cluster bootstrap` ends by mailing this list to that address, without any
password, and says whether the message reached the inbox. To send it again:
`python3 noah.py cluster welcome-mail`. It tests the inside of the mail server only: for mail
from and to the Internet, see [Mail prerequisites](#mail-prerequisites-stalwart).

---

## Mail prerequisites (Stalwart)

Stalwart is part of the `full` profile. To leave it out, **before the cluster is deployed**:

```bash
python3 noah.py setup gitops --domain your-domain.com --without-stalwart
git add gitops/ && git commit -m 'chore: leave Stalwart mail out' && git push
```

The manifests and secrets stay in place, and the choice is kept until `--with-stalwart` or
`--profile full`. Without Stalwart, also set
`TF_VAR_mail_enabled=false` so the mail ports stay closed.

Delivering real mail needs three things no manifest can do:

1. **Inbound ports and reverse DNS.** Both are variables of `Infra/aws/`. The ports are
   open by default (`mail_enabled`); the reverse DNS is set only on request:

   ```bash
   export TF_VAR_mail_ptr_domain=mail.your-domain.com   # PTR of the Elastic IP
   python3 noah.py garage infra apply --operator-cidr <cidr>
   ```

   AWS accepts the PTR only once `mail.your-domain.com` already resolves to the Elastic
   IP: apply it after external-dns has published the record. Without a matching PTR
   (plus SPF, DKIM and DMARC, which external-dns publishes), Gmail and Outlook reject or
   spam-folder your mail.
2. **Outbound TCP 25.** EC2 blocks it by default. Ask AWS to lift it with the
   "Request to Remove Email Sending Limitations" form; it is an account-level request.
   Until then Stalwart receives mail and queues what it sends outside.
3. **One Stalwart restart after its first configuration run.** Automatic: the
   `stalwart-config` Job does it for every new plan revision. To force one, run
   `kubectl -n stalwart delete pod stalwart-0`. Without it, Stalwart starts neither
   the in-cluster relay listener (`:2525`) nor the web sign-in through Authentik until
   it restarts.

**Outside AWS** the same three needs apply, through other channels:

- **OVHcloud instance**: outbound TCP 25 is blocked by default on Public Cloud; ask
  OVHcloud support to lift it. The reverse DNS `mail.<domain>` is automatic: once
  external-dns has published the A record, run the same
  `garage infra apply --target ovh` again. Before that, the command says why it waits.
  The address is released by `destroy`: the next instance needs both steps again.
  Until support lifts it, outbound 465 and 587 are blocked too (seen on 27 December 2026):
  a mail gateway is reachable on port 2525 only, and NOAH does not configure one.
  Incoming mail is not affected: on 1 January 2027 Stalwart logged connections from the
  Internet on port 25. Many home connections filter that port on the way out: a test
  from the workstation that fails proves nothing. Send a mail from another provider.
- **Physical machine**: ask the network operator for the reverse DNS and outbound port 25.
  Many non-business connections block it with no recourse; Stalwart is then limited to
  receiving mail and to in-cluster notifications.
- `cluster preflight` reports outbound port 25 when Stalwart is enabled, as a warning.

How users get a mailbox, how the notification relay works and the known limits:
[Operations Guide → Mail](OPERATIONS_GUIDE.md#mail-stalwart).

---

## Tearing down

**On OVHcloud or AWS**, one command deletes the machines, then the domain records NOAH
created. It asks for the domain, and the web page (*Remove*) does the same:

```bash
python3 noah.py uninstall
```

> **The backups go too**: they are on the storage machines. Download first what you want
> to keep.

If it stops half-way, run it again: it continues with what is left. It leaves the keys on this machine, the repository, and its "NOAH FluxCD deploy key", to
delete in the GitHub settings. On AWS, still check the Spot requests as below. The rest of
this section is for a server you installed yourself, and for doing it by hand.

```bash
python3 noah.py garage infra destroy --operator-cidr <cidr>   # --auto-approve without a terminal
aws ec2 describe-spot-instance-requests --filters Name=state,Values=open,active --region eu-west-3
```

The second command must return nothing: a persistent Spot request that survives
relaunches an instance outside the state. The AWS provider ≥ 5.86.0 (pinned) cancels the
requests of the instances it destroys. **Do not terminate the instances from the console
first**: OpenTofu then drops them from its state at refresh and never cancels their
requests, which AWS fulfils again within two minutes. Cancel a survivor with
`aws ec2 cancel-spot-instance-requests --spot-instance-request-ids <id>`, then terminate
the instance it launched. On OVHcloud, add `--target ovh`; the second command does not apply.

**DNS records outlive the cluster.** external-dns deletes records only while it runs;
once the machines are gone, the A records still point at the released address, which
the provider can hand to someone else. `python3 noah.py cluster clean-dns` lists and deletes
those external-dns marked as NOAH's, and no other. Run it *after* destroying: a live
external-dns creates them again.
The "NOAH FluxCD deploy key" also stays in the GitHub repository settings: delete it there.

**A domain left without mail** can be protected from spoofing by two hand-made TXT records:
`v=spf1 -all` on the domain and `v=DMARC1; p=reject;` on `_dmarc`. **Delete both before
deploying again**: external-dns does not own them, so it would keep them instead of
publishing Stalwart's, and outgoing mail would be refused.

**Outside AWS**, the host firewall outlives K3s unless removed. `cluster destroy` removes
it when run on the node itself; from the workstation, remove it by hand:

```bash
ssh <user>@<node> 'sudo systemctl disable --now noah-host-firewall; sudo nft destroy table inet noah_host'
```

To reset only the cluster: `python3 noah.py cluster destroy --force`, then
`cluster bootstrap`. `destroy` keeps the canonical store, so the domain, node IP and
Cloudflare token survive; `--purge-secrets` wipes them too.

---

## Troubleshooting

### Node `NotReady`, Cilium in `Init:CrashLoopBackOff`

The Cilium agent cannot reach the API server. The bootstrap pass uses `127.0.0.1`; an
older clone used the node's inventory address, which the security group blocks for
anything but the operator CIDR. Fix it on the node:
`cilium upgrade --reuse-values --set k8sServiceHost=127.0.0.1`.

### `garage infra apply` fails with `InvalidParameterValue: Invalid rule description`

EC2 accepts only `a-zA-Z0-9. _-:/()#,@[]+=&;{}!$*` in security group rule descriptions.
An em dash or a `§` stops the apply half-way; fix the description and re-apply.

### Bootstrap fails at `host-firewall`: "a new SSH connection was refused"

`--operator-cidr` does not contain the address the workstation reaches the node from
(behind NAT, check `curl -s https://checkip.amazonaws.com`). The rollback timer removes
the rules two minutes after they were loaded; wait, then bootstrap again with the right
prefix. Nothing else was changed: the role runs before K3s.

### `cluster preflight` fails

Each line names the requirement and what was seen. A bootstrap
that stopped half-way is resumed by running it again: the workstation remembers the machine in
`.noah/started-machines.json`. `C11` on a machine that already ran NOAH means K3s is installed
and this file does not know it (another workstation, or a first run with `--skip-preflight`):
add `--skip-preflight` to go on with it. A requirement reported `unknown` blocks too: the preflight does not pass what it
could not check.

### Kustomizations not progressing

```bash
kubectl get kustomization -A
kubectl describe kustomization infrastructure -n flux-system
```

- **`GitRepository "noah" not found`**: `noah-source.yaml` is missing from
  `clusters/production/`. Re-run bootstrap.
- **Dependency not ready**: normal during the first rollout; stages wait on each other.
- **Stuck for 30 minutes on the health checks of an older revision** (a failed Job, for
  instance): `kubectl -n flux-system rollout restart deploy/kustomize-controller`.
- **SOPS decryption failed** (`no identity matched any of the recipients`): the material
  was encrypted with another Age key (after `setup reset`, or from a fresh clone).
  Re-run `setup gitops`, push, then `flux reconcile kustomization flux-system --with-source`.

### Services unreachable

```bash
kubectl get pods -A
kubectl get ingress -A
dig +short auth.your-domain.com
```

`cluster verify` run from the workstation probes the published address; run on the node
it probes the node's own addresses, because an EC2 instance cannot reach its Elastic IP.

### Certificate errors

```bash
kubectl get certificate -A
kubectl describe challenge -A
```

Certificates need resolvable DNS; allow about five minutes after the records appear.

### DNS records not created

```bash
kubectl logs -n external-dns -l app.kubernetes.io/name=external-dns
# "authentication error" → invalid token   "permission denied" → token scope
```

### Stalwart

| Symptom | Cause and fix |
|---|---|
| Web UI answers 502 | the ingress pod got banned as a "port scanner"; the plan trusts forwarded headers and allow-lists the pod network. Check with `stalwart-cli query BlockedIp` |
| `stalwart-config` Job never re-runs after a plan change | bump `noah/apply-plan-revision` in `provision-config-job.yaml` |
| Authentik or Nextcloud mail fails, `Connection refused` on 2525 | restart Stalwart once after the first configuration |
| SSO user gets "Invalid password" on Authentik from the Stalwart login | the typed address is not their Authentik email |

### Resource shortfall

```bash
kubectl top nodes
kubectl top pods -A
```

---

## Validation checklist

```bash
kubectl get pods -A             # all Running or Completed
kubectl get kustomization -A    # all Ready=True
kubectl get helmrelease -A      # all Ready
kubectl get certificate -A      # all Ready
```

- [ ] All Kustomizations and HelmReleases `Ready`
- [ ] DNS resolves to the node IP; HTTPS has a valid Let's Encrypt certificate
- [ ] Authentik login succeeds (`akadmin`)
- [ ] Headlamp signs in through Authentik; Hubble asks for an Authentik login
- [ ] Nextcloud offers "Log in with Authentik"
- [ ] `garage status` shows every node healthy and the five buckets
- [ ] Stalwart *(if enabled)*: ports 465 and 993 present a valid certificate, and
      `kubectl -n authentik exec deploy/authentik-worker -- ak test_email <your address>`
      lands in the Inbox
