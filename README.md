<p align="center">
  <img src="docs/images/banner.svg" alt="NOAH: Network Operations & Automation Hub" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue" alt="AGPL-3.0"></a>
  <a href="https://github.com/Engelnicolas/NOAH-comprehensive-open-source-infrastructure/releases"><img src="https://img.shields.io/badge/release-v1.0-22D3EE" alt="Release v1.0"></a>
  <img src="https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white" alt="Python 3.12+">
  <img src="https://img.shields.io/badge/K3s-embedded%20etcd-FFC61C?logo=k3s&logoColor=black" alt="K3s">
  <img src="https://img.shields.io/badge/GitOps-FluxCD%20v2.10.2-5468FF?logo=flux&logoColor=white" alt="FluxCD v2.10.2">
  <img src="https://img.shields.io/badge/IaC-OpenTofu-FFDA18?logo=opentofu&logoColor=black" alt="OpenTofu">
</p>

# NOAH: a complete platform, installed from your browser

**Give NOAH a domain and an OVHcloud or AWS account; get back an SSO-protected,
HTTPS-terminated, GitOps-reconciled Kubernetes platform, with its object storage kept out
of the cluster's reach.** A web installer asks the questions, shows the machines before
creating them, then does the work: OpenTofu for the machines, Ansible for their contents,
FluxCD for everything that runs on the cluster. A server you already have works too.

<p align="center">
  <a href="docs/videos/installateur-visite.mp4"><img src="docs/videos/installateur-visite.webp" alt="Animated tour of the web installer: the tools found on this machine, the choice between OVHcloud, AWS and an existing server, the number of storage machines, then the domain and the applications to install." width="800"></a>
  <br>
  <sub>The web installer: where to run, how many storage machines, which applications. <a href="docs/videos/installateur-visite.mp4">Full-size video</a> (12 s)</sub>
</p>

<p align="center">
  <a href="#getting-started"><b>Getting started</b></a>
  &nbsp;·&nbsp;
  <a href="docs/DEPLOYMENT_GUIDE.md">Deployment Guide</a>
  &nbsp;·&nbsp;
  <a href="docs/OPERATIONS_GUIDE.md">Operations Guide</a>
  &nbsp;·&nbsp;
  <a href="docs/README.md">All docs</a>
</p>

## Why NOAH

| | |
|---|---|
| 🧭 **A web installer** | Seven screens, from the tools on your machine to the first sign-in. It checks what can fail before you spend anything, and resumes where it stopped. |
| ☁️ **OVHcloud or AWS** | OpenTofu creates the machines in your own account, from the same installer. Or bring a server with Ubuntu, a fixed public address and SSH access. |
| 🔁 **GitOps for real** | FluxCD reconciles `gitops/` continuously. You change the platform with `git push`, not `kubectl apply`. |
| 🔐 **Secrets never in Git** | A SOPS/Age-encrypted store is the single source of truth; secrets reach the cluster out of band. |
| 🪪 **Single sign-on everywhere** | Authentik fronts Headlamp, Hubble, Nextcloud, Stalwart and Jitsi: one login, OIDC or forward-auth. |
| 🌐 **DNS and TLS on autopilot** | external-dns writes the Cloudflare records, cert-manager gets Let's Encrypt certificates. |
| 🛡️ **Storage out of reach** | Garage, the S3 tier, runs on separate machines in a private subnet with its own keys. Daily backups are encrypted, and daily ZFS snapshots keep them for 30 days even if a compromised cluster deletes them. |
| 🧱 **Closed by default** | A provider security group in front of the machines, a Cilium network baseline inside the cluster and, outside AWS, a firewall on the host itself before K3s is installed. |
| 🚧 **Web traffic watched** | CrowdSec reads the ingress log and its WAF checks each request against known flaws, on by default. It starts in observation: alerts, no ban. |
| ✉️ **Mail included** | Stalwart (SMTP, IMAP, JMAP) is deployed by default, signs users in through Authentik and relays the platform's notifications. |

## How it works

<p align="center">
  <img src="docs/images/how-it-works.svg" alt="The operator workstation runs the NOAH web installer: OpenTofu creates the machines at OVHcloud or AWS, Ansible installs K3s, Cilium and Flux on the compute node and reaches the Garage nodes through it. The workstation pushes the manifests to GitHub and Flux pulls them into the cluster. external-dns and cert-manager handle Cloudflare DNS and Let's Encrypt. Users reach the cluster over HTTPS, the mail ports and, when Jitsi Meet is enabled, the video ports. The cluster stores its objects in Garage, in a private subnet." width="100%">
</p>

The **workstation** runs the installer and is the only place that holds every key. It
creates the machines with OpenTofu, then configures them with Ansible over SSH: K3s, Cilium
and Flux on the **compute node**, ZFS and Garage on the **storage nodes**, which it reaches
through the compute node as a jump host with a key the cluster never sees.

From then on, **Git drives the cluster.** Flux pulls `clusters/production/` and `gitops/`
from GitHub and reconciles them in four ordered stages: infrastructure, certificate
issuers, applications, extra applications. Application secrets are rendered from the
encrypted store and applied directly, never committed.

**Every web application signs in through Authentik.** external-dns publishes each
hostname in Cloudflare, cert-manager obtains its certificate, and Traefik serves it
on the node's ports 80 and 443. In front of them, Traefik asks **CrowdSec** which addresses
are banned and submits each request to its WAF; if CrowdSec is down, the traffic passes.
Applications that need object storage get one S3 key per
bucket on Garage, over TLS; granting write in Garage grants delete, which is why the
Garage nodes keep ZFS snapshots the cluster cannot touch.

## What gets deployed

| Component | Role | Version |
|---|---|---|
| **K3s** | Kubernetes, embedded etcd | v1.30.5+k3s1 |
| **Cilium** | eBPF CNI, Hubble network observability, host firewall | chart 1.20.x (`>=1.20.4 <1.21.0`, bounded while the host firewall is on) |
| **FluxCD** | GitOps reconciliation | v2.10.2 |
| **Traefik** | L7 ingress on the node's :80/:443 (`hostPort`) | v3.8, chart ≥ 43.4.0 |
| **cert-manager** | Let's Encrypt certificates | chart ≥ 1.21.3 |
| **external-dns** | Cloudflare DNS records | chart ≥ 1.23.0 |
| **Authentik** | SSO, OIDC and forward-auth provider | chart ≥ 2026.8.5 |
| **Headlamp** | Kubernetes dashboard, OIDC | chart ≥ 0.46.0 |
| **Hubble UI** | Live network flows, forward-auth | with Cilium |
| **Nextcloud** *(optional)* | File sync and share, OIDC | chart ≥ 9.4.4 |
| **Stalwart** *(optional)* | Mail server: SMTP, IMAP, JMAP | v1.4.0 |
| **Jitsi Meet** *(optional)* | Video meetings | stable-11653 |
| **coturn** | Relay of Jitsi for networks that block UDP | 4.19.2 |
| **CrowdSec** and its WAF *(on by default)* | Watch the web traffic; in observation until you let them block | chart 0.24.x (`>=0.24.3 <0.25.0`) |
| **Garage** | S3 object storage, outside the cluster | v1.0.1 |

The installer offers two presets: **Minimal** deploys the network and identity layer only,
**Full** adds Nextcloud, mail and Jitsi Meet. Each application can also be ticked on its
own; Nextcloud and mail cannot be removed afterwards. CrowdSec and its WAF are ticked in
both: [CrowdSec](docs/OPERATIONS_GUIDE.md#crowdsec).

Chart versions are ranges (`>=floor <next-major`), so Flux picks up minor releases on its
own. Where each version is pinned: [`.claude/CLAUDE.md`](.claude/CLAUDE.md#where-versions-are-pinned).

## Getting started

**What you need**

- A Linux machine you control, with an encrypted disk, `git`, and Podman or Docker. It will
  hold every key of the platform.
- A domain on **Cloudflare**, with an API token scoped to it.
- A **GitHub** fork of this repository that you can push to over SSH, and a token so that
  NOAH can register Flux's read-only key.
- An account at one of the two providers, or a server that meets the
  [host contract](docs/DEPLOYMENT_GUIDE.md#host-contract):

| | OVHcloud | AWS |
|---|---|---|
| Machines created | one compute instance and 0, 2 or 3 storage instances, in GRA11 (Gravelines) | one compute instance and 2 or 3 storage instances, in eu-west-3 (Paris) |
| Prepare first | a Public Cloud project attached to a vRack, API credentials, and **port 25 unblocked by support**: until then OVHcloud also refuses the firewall rules NOAH creates | an AWS account and its credentials; port 25 unblocked if you want outgoing mail |
| Details | [Using `Infra/ovh/`](Infra/README.md#using-infraovh) | [Storage tier on AWS](docs/DEPLOYMENT_GUIDE.md#storage-tier-on-aws-steps-1-to-3) |

**Open the installer** from your clone. The first start builds an image of about 1.4 GB
that holds every tool:

```bash
git clone git@github.com:<you>/<your-fork>.git noah && cd noah
container/noah web
```

It prints an address that works once, on `127.0.0.1:8686`: the page is reachable from this
machine only. Then follow the seven screens:

1. **This machine**: the tools are checked and the encryption keys created.
2. **Where**: OVHcloud, AWS or a server you have, and the number of storage machines.
3. **Accounts**: provider, Cloudflare and GitHub.
4. **Applications**: the domain and what to install on it.
5. **Review**: the checks, then the exact machines OpenTofu will create. Nothing is created
   before you approve; NOAH does not know the price.
6. **Installation**: progress step by step. You can close the page, but keep the machine on.
7. **Finish**: the addresses, the first sign-in, and the keys to copy somewhere safe.

Afterwards the same page is a **dashboard**: sign-in details, activity log, restoring an
application from a backup, removing the platform.

> [!IMPORTANT]
> **Where things stand.** The platform has been deployed end to end on AWS and on OVHcloud.
> The web installer is newer: its first real run, on OVHcloud on 1 January 2027, stopped
> three times and was finished by hand. Those causes are fixed, but no complete run on new
> machines has confirmed it yet, and it has not been run on AWS. Read the review screen
> before you approve it.

The [Deployment Guide](docs/DEPLOYMENT_GUIDE.md#guided-installation) covers the installer in
detail, including on a [dedicated administration machine](docs/DEPLOYMENT_GUIDE.md#on-an-administration-machine),
and every step carried out by hand.

## Service access

<p align="center">
  <a href="docs/videos/plateforme-visite.mp4"><img src="docs/videos/plateforme-visite.webp" alt="Animated tour of an installed platform: signing in to Authentik, its application portal, then Nextcloud, Headlamp and Hubble opened with the same session." width="800"></a>
  <br>
  <sub>One sign-in, then Nextcloud, Headlamp and Hubble. <a href="docs/videos/plateforme-visite.mp4">Full-size video</a> (25 s)</sub>
</p>

| Service | URL | Sign-in |
|---|---|---|
| Authentik | `https://auth.<domain>` | `akadmin`, password under **Sign-in details** in the installer |
| Headlamp | `https://headlamp.<domain>` | Sign in with OIDC → Authentik |
| Cilium GUI (Hubble UI) | `https://cilium.<domain>` | Authentik forward-auth |
| Nextcloud | `https://nextcloud.<domain>` | Log in with Authentik, or local `admin` |
| Stalwart | `https://mail.<domain>/account/` | your Authentik email address → Authentik |
| Stalwart console | `https://mail.<domain>/admin/` | Authentik, or break-glass `admin` |
| Jitsi Meet | `https://meet.<domain>/<room>` | Authentik to organise; guests need no account |

In Stalwart a user's mailbox is their Authentik email, so give people a `<name>@<domain>` address in Authentik. Sending
to the outside world from AWS or OVHcloud needs the provider to lift its outbound port 25 block; see
[Mail prerequisites](docs/DEPLOYMENT_GUIDE.md#mail-prerequisites-stalwart).

## Secrets

<p align="center">
  <img src="docs/images/secrets.svg" alt="Cluster secrets are encrypted to the cluster Age key and applied out of band; Garage administration secrets are encrypted to a second Age key that never reaches any node; both identities are escrowed offline on separate media; Git holds no secret." width="100%">
</p>

- **Two identities, two stores.** `Age/keys.txt` protects the cluster secrets,
  `Age/garage-admin.txt` the Garage administration secrets. The second one never leaves
  the workstation, and the canonical store refuses Garage administration keys outright.
- **Never committed, never reconciled by Flux.** NOAH renders Kubernetes `Secret`
  manifests from the store and applies them directly,
  during the installation and at each [rotation](docs/OPERATIONS_GUIDE.md#rotating-a-secret).
- **Back up both identities offline, separately.** Losing one makes everything it
  protects unrecoverable, and neither can decrypt the other's store.

## Requirements

| | Minimum | Recommended |
|---|---|---|
| CPU | 4 cores | 8 cores |
| RAM | **16 GB** | **32 GB** |
| Disk | 1 × NVMe 250 GB | 2 × NVMe 500 GB, mirrored |
| Network | 1 GbE | 2.5 GbE or better |

- **Nodes:** Ubuntu Server 26.04 LTS is the reference. The Ansible roles install packages
  with `apt` only, so Debian-family systems; RHEL-family nodes are not supported. Kernel
  5.10 or newer for Cilium's eBPF datapath, NVMe or SSD for
  `/var/lib/rancher/k3s`. Garage nodes: 2 vCPU, 4 GB, one data disk (two, mirrored, in
  production).
- **Host contract:** outside AWS the node also needs a **fixed** public IPv4 address,
  passwordless `sudo`, no network inside `10.42.0.0/16` or `10.43.0.0/16`, and a
  synchronised clock. The installer checks the whole contract; see the
  [Deployment Guide](docs/DEPLOYMENT_GUIDE.md#a-host-outside-aws).
- **Workstation:** Linux with Podman (without root) or Docker; the tools are in the image.
  macOS and Windows are untried. To do without a container, see the
  [Deployment Guide](docs/DEPLOYMENT_GUIDE.md#prepare-the-workstation).
- **8 GB is not enough.** Authentik alone takes about 2 GB before Nextcloud, its database,
  Cilium, Hubble and the ingress controller.

### On availability

Adding nodes gives you **etcd quorum and scheduling capacity, not high availability.**
The entry point is single: one ingress controller bound to one node's ports through
`hostPort` (so every rollout is a brief outage), every DNS record pointing at that node,
and joining servers and the kubeconfig targeting it too. Lose that node and the cluster
survives; the traffic does not. Real HA needs a floating entry point, not implemented
today.

## Repository layout

```
NOAH/
├── container/               the installer and all its tools, in a container
├── noah.py                  entry point, run from the repository root
├── Scripts/                 Python modules; the web installer is in Scripts/installer/
├── Ansible/                 playbooks and roles: K3s, Cilium, Flux, secrets, Garage, NAT
├── Infra/                   OpenTofu: ovh/, aws/; baremetal/ (inventory only)
├── clusters/production/     Flux Kustomizations: the reconciliation root
├── gitops/                  what Flux reconciles: infrastructure/, apps/, apps-extra/
├── Tests/                   pytest suite
├── docs/                    guides, diagrams (images/) and screen recordings (videos/)
├── Age/  Secrets/  Kube/    local only, gitignored: identities, stores, kubeconfig
└── .claude/                 guidance, reviewer agent and conventions for Claude Code
```

## For developers

```bash
NOAH_SKIP_ANSIBLE=true pytest Tests/ -q     # the suite; integration and cluster markers excluded
ruff check Scripts/ noah.py
bandit -r Scripts/ noah.py -ll
tofu -chdir=Infra/aws fmt -check             # same for Infra/ovh; then `tofu init` and `tofu validate`
```

`noah.py` re-execs itself under `.venv/bin/python3` and puts the venv on `PATH`, so
`python3 noah.py` always runs with the right interpreter and tools. On GitHub, CodeQL and
GitGuardian scan every pull request; there is no other CI, so run the checks above
yourself.

Working on NOAH with Claude Code? Start with [`.claude/CLAUDE.md`](.claude/CLAUDE.md): the
map of the code, the invariants, and the pitfalls already paid for.

## Contributing

Issues and pull requests are welcome; read [`CONTRIBUTING.md`](docs/CONTRIBUTING.md)
first. NOAH uses the [Developer Certificate of Origin](docs/DCO): sign off your commits
with `git commit -s`. No CLA, and you keep your copyright.

## License

Copyright (C) 2026 Nicolas Engel

NOAH is free software under the **GNU Affero General Public License, version 3 or
later**. Full text in [`LICENSE`](LICENSE), project notice in [`COPYRIGHT`](COPYRIGHT).
If you modify NOAH and make it available to users over a network, you must offer them
the corresponding source code.
