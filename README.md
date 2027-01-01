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

# NOAH: a Kubernetes platform from one CLI

**Give NOAH a domain and machines; get back an SSO-protected, HTTPS-terminated,
GitOps-reconciled Kubernetes platform, with its object storage kept out of the cluster's
reach.** One Python CLI drives OpenTofu for the machines, Ansible for their contents and
FluxCD for everything that runs on the cluster. Git holds the manifests; the secrets never
go near it.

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
| 🧭 **One entry point** | `python3 noah.py` for everything. The domain and node IP are recorded once, then reused as defaults by every later command. |
| 🔁 **GitOps for real** | FluxCD reconciles `gitops/` continuously. You change the platform with `git push`, not `kubectl apply`. |
| 🔐 **Secrets never in Git** | A SOPS/Age-encrypted store is the single source of truth; secrets reach the cluster out of band. |
| 🪪 **Single sign-on everywhere** | Authentik fronts Headlamp, Hubble, Nextcloud, Stalwart and Jitsi: one login, OIDC or forward-auth. |
| 🌐 **DNS and TLS on autopilot** | external-dns writes the Cloudflare records, cert-manager gets Let's Encrypt certificates. |
| 🛡️ **Storage out of reach** | Garage, the S3 tier, runs on separate machines in a private subnet with its own keys. Daily backups are encrypted, and daily ZFS snapshots keep them for 30 days even if a compromised cluster deletes them. |
| ☁️ **Machines as code** | OpenTofu creates the AWS target (Spot, one zone, encrypted state) and an OVHcloud instance; bare metal uses the same hand-written inventory file. |
| 🖥️ **Any host that meets the contract** | Outside AWS, `cluster preflight` checks the machine and a host firewall closes it before K3s is installed. Deployed end to end on OVHcloud; physical machines: code ready, not yet validated. |
| 🚧 **Web traffic watched** | CrowdSec reads the ingress log and its WAF checks each request against known flaws, on by default. It starts in observation: alerts, no ban. |
| ✉️ **Mail included** | Stalwart (SMTP, IMAP, JMAP) is deployed by default, signs users in through Authentik and relays the platform's notifications. |

## How it works

<p align="center">
  <img src="docs/images/how-it-works.svg" alt="The operator workstation runs the NOAH CLI: OpenTofu creates the machines, Ansible installs K3s, Cilium and Flux on the compute node and reaches the Garage nodes through it. The workstation pushes the manifests to GitHub and Flux pulls them into the cluster. external-dns and cert-manager handle Cloudflare DNS and Let's Encrypt. Users reach the cluster over HTTPS, the mail ports and, when Jitsi Meet is enabled, the video ports. The cluster stores its objects in Garage, in a private subnet." width="100%">
</p>

The **workstation** is the only place that holds every key. It creates the machines with
OpenTofu, then configures them with Ansible over SSH: K3s, Cilium and Flux on the
**compute node**, ZFS and Garage on the **storage nodes**, which it reaches through the
compute node as a jump host with a key the cluster never sees.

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
| **Stalwart** *(optional)* | Mail server: SMTP, IMAP, JMAP | v0.16.27 |
| **Jitsi Meet** *(optional)* | Video meetings | stable-11653 |
| **coturn** | Relay of Jitsi for networks that block UDP | 4.19.2 |
| **CrowdSec** and its WAF *(on by default)* | Watch the web traffic; in observation until you let them block | chart 0.24.x (`>=0.24.3 <0.25.0`) |
| **Garage** | S3 object storage, outside the cluster | v1.0.1 |

Two profiles: `setup gitops --profile minimal` deploys the network and identity layer only,
`--profile full` adds the three optional applications. `--with-<app>` and `--without-<app>`
(`nextcloud`, `stalwart`, `jitsi`) adjust either one:
[Choose a profile](docs/DEPLOYMENT_GUIDE.md#choose-a-profile). 
Both profiles include CrowdSec and its WAF; `--without-crowdsec` leaves the two out. They
were tried on a workstation, not yet on a cluster:
[CrowdSec](docs/OPERATIONS_GUIDE.md#crowdsec).

Chart versions are ranges (`>=floor <next-major`), so Flux picks up minor releases on its
own. Where each version is pinned: [`.claude/CLAUDE.md`](.claude/CLAUDE.md#where-versions-are-pinned).

## Getting started

<p align="center">
  <img src="docs/images/deployment-flow.svg" alt="Once: setup initialize and garage admin init. Storage tier, cloud target only: 1 garage infra apply, 2 garage nat, 3 garage deploy and provision. Cluster, every target: 4 setup gitops and git push, 5 cluster bootstrap, 6 cluster verify." width="100%">
</p>

You need a domain on Cloudflare with an API token scoped to it, a GitHub token for the
deploy key and, for the AWS target, an AWS account (`aws login`). Run every command
**from the repository root**.

```bash
git clone https://github.com/Engelnicolas/NOAH-comprehensive-open-source-infrastructure.git && cd NOAH-comprehensive-open-source-infrastructure
python3 noah.py setup initialize            # tools, venv, Age key, Cloudflare token
python3 noah.py garage admin init           # second Age identity, Garage secrets

# 1-3. Storage tier (AWS target; on bare metal, write Infra/baremetal/infra-inventory.json)
python3 noah.py garage infra init
python3 noah.py garage infra apply --operator-cidr <your-ip>/32
python3 noah.py garage nat       --from-infra Infra/aws/infra-inventory.json
python3 noah.py garage deploy    --from-infra Infra/aws/infra-inventory.json --domain your-domain.com
python3 noah.py garage provision --from-infra Infra/aws/infra-inventory.json

# Outside AWS (OVHcloud instance, physical machine): check the host contract first
python3 noah.py cluster preflight --node <node-ip> --node-ip <node-public-ip>

# 4-6. Cluster (on an existing host, start here)
python3 noah.py setup gitops --domain your-domain.com --node-ip <node-public-ip> --profile full   # or minimal
git add gitops/ && git commit -m "chore: configure domain" && git push
GITHUB_TOKEN=<token> python3 noah.py cluster bootstrap --operator-cidr <your-ip>/32
python3 noah.py cluster verify              # 15 to 45 minutes
python3 noah.py password show-password      # Authentik admin: akadmin
```

The same steps can be driven for you, from a browser or from the terminal. Both run the
commands above, show the machines before creating them, and resume where they stopped:

```bash
python3 noah.py web        # seven screens, on http://127.0.0.1:8686, this machine only
python3 noah.py install    # the same in the terminal
```

Without `apt`, or to keep the tools off your machine, `container/noah web` does it in a
container (Linux, Podman or Docker).

The guided installation is new and **has not yet installed a real platform**. See the
[Deployment Guide](docs/DEPLOYMENT_GUIDE.md#guided-installation).

> [!IMPORTANT]
> `setup initialize` installs system packages with `apt` only. This and every other
> prerequisite are covered in the [Deployment Guide](docs/DEPLOYMENT_GUIDE.md).

## Service access

| Service | URL | Sign-in |
|---|---|---|
| Authentik | `https://auth.<domain>` | `akadmin` + `noah password show-password` |
| Headlamp | `https://headlamp.<domain>` | Sign in with OIDC → Authentik |
| Cilium GUI (Hubble UI) | `https://cilium.<domain>` | Authentik forward-auth |
| Nextcloud | `https://nextcloud.<domain>` | Log in with Authentik, or local `admin` |
| Stalwart | `https://mail.<domain>/account/` | your Authentik email address → Authentik |
| Stalwart console | `https://mail.<domain>/admin/` | Authentik, or break-glass `admin` |
| Jitsi Meet | `https://meet.<domain>/<room>` | Authentik to organise; guests need no account |

In Stalwart a user's mailbox
is their Authentik email, so give people a `<name>@<domain>` address in Authentik. Sending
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
  manifests from the store and applies them directly: at bootstrap, with
  `noah secrets apply`, and on rotation with `noah secrets rotate --apply`.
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
  synchronised clock. `cluster preflight` checks the whole contract; see the
  [Deployment Guide](docs/DEPLOYMENT_GUIDE.md#a-host-outside-aws).
- **Workstation:** Python 3.12+ (required by the pinned `ansible-core`), `kubectl`,
  `flux`, `age`, `sops`, and `tofu` for the AWS target.
- **8 GB is not enough.** Authentik alone takes about 2 GB before Nextcloud, its database,
  Cilium, Hubble and the ingress controller.

### On availability

Adding nodes gives you **etcd quorum and scheduling capacity, not high availability.**
The entry point is single: one ingress controller bound to one node's ports through
`hostPort` (so every rollout is a brief outage), every DNS record pointing at that node,
and joining servers and the kubeconfig targeting it too. Lose that node and the cluster
survives; the traffic does not. Real HA needs a floating entry point, not implemented
today.

## CLI reference

```
noah.py
├── web           the installer in a browser, on this machine only
├── install       the whole installation, or what is left of it
├── uninstall     deletes the machines, their data and backups, the domain records
├── setup         initialize · gitops · publish · export-keys · doctor · update-sops · reset
├── garage        admin {init, show, set-cloud} · infra {init, plan, apply, power, destroy}
│                 nat · deploy · provision · status
├── cluster       bootstrap · verify · status · add-nodes · clean-dns · destroy
├── flux          sync · status · logs
├── secrets       canonical · apply · rotate · generate · validate · regenerate · init
├── password      show-password · new
├── certificates  generate-certs · list · deploy-manager
├── config        show · domains · helm-values · override
├── test          sso · headlamp · cilium
└── status        overall status of deployed services
```

Every command takes `--help`. In a script, `noah.py --non-interactive` turns every
question into an error, and `--events` adds progress as JSON lines.

## Repository layout

```
NOAH/
├── noah.py                  CLI entry point, run from the repository root
├── Scripts/                 Python modules behind each command group
├── Ansible/                 playbooks and roles: K3s, Cilium, Flux, secrets, Garage, NAT
├── Infra/                   OpenTofu: aws/ (written), baremetal/ (inventory only)
├── clusters/production/     Flux Kustomizations: the reconciliation root
├── gitops/                  what Flux reconciles: infrastructure/, apps/, apps-extra/
├── container/               noah.py with all its tools, in a container
├── Tests/                   pytest suite
├── docs/                    guides and the diagrams in docs/images/
├── Age/  Secrets/  Kube/    local only, gitignored: identities, stores, kubeconfig
└── .claude/                 guidance, reviewer agent and conventions for Claude Code
```

## For developers

```bash
NOAH_SKIP_ANSIBLE=true pytest Tests/ -q     # the suite; integration and cluster markers excluded
ruff check Scripts/ noah.py
bandit -r Scripts/ noah.py -ll
tofu -chdir=Infra/aws fmt -check             # then `tofu init` and `tofu validate`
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
