# CLAUDE.md

Guidance for Claude Code working in the NOAH repository. Read it whole before the first
change: the pitfalls section records mistakes that already cost hours.

## Behavioral prerequisites

These rules apply to every task, without exception.

1. **If ambiguous: ask, don't choose silently.** Stop and ask one focused question before writing any code.
2. **Minimal diff.** Touch only what is explicitly requested. No opportunistic cleanup, no "while I'm here" changes.
3. **Define "Done" before starting.** State in one line what the completed task looks like, then proceed.
4. **Verify in code, never assume.** Read the actual source before referencing a function, path, or version.
5. **Minimum code.** No speculative features, no extra abstractions, no future-proofing.
6. **Never push, merge or delete without explicit user confirmation** (branches, cloud resources, DNS records). Work on a branch by default; push directly to `main` when the user asks for it. A direct push skips CodeQL and GitGuardian, which run only on pull requests.

## What NOAH is

A Python CLI (`noah.py`, Click) that builds a Kubernetes platform:

- **Machines**: OpenTofu in `Infra/aws/` or `Infra/ovh/` (or a hand-written inventory for bare metal).
- **Machine contents**: Ansible (`Ansible/`): K3s, a first Cilium pass, Flux bootstrap,
  out-of-band secrets; ZFS, Garage and the TLS proxy on the storage nodes; NAT.
- **Everything on the cluster**: FluxCD reconciling `clusters/production/` and `gitops/`
  from this repository: Cilium, Traefik, cert-manager, external-dns, CoreDNS,
  Authentik, Headlamp, Hubble UI, and three optional applications: Nextcloud, Stalwart, Jitsi Meet (DESIGN.md D20).
- **Object storage**: Garage on separate machines, out of the cluster's reach.

Picture of the whole: `docs/images/how-it-works.svg`. Order of operations:
`docs/images/deployment-flow.svg`.

**Always run NOAH from the repository root**: it checks for `Scripts/`, `Ansible/`,
`noah.py`. Run it from the operator workstation, not from the compute node.

## Repository map

| Path | What lives there |
|---|---|
| `noah.py` | every CLI command; Garage and `garage infra` (the OpenTofu wrapper) are defined inline |
| `Scripts/cluster_create/` | `bootstrap_utils.py` (bootstrap, add-nodes), `preflight_utils.py` (host contract), `verify_utils.py`, `flux_utils.py` |
| `Scripts/gitops/gitops_init.py` | `setup gitops`: placeholder filling, profiles and toggles of the optional applications, templates of every out-of-band Secret (`render_app_secret_manifests`) |
| `Scripts/security/` | `canonical_store.py` (cluster store, refuses Garage admin keys), `security_manager.py` (secret generators), `sops_client.py`, `set_cloudflare_token.py`, rotation |
| `Scripts/garage/` | `admin_store.py` (second Age identity, `tofu_environment`), `garage_deploy.py`, `garage_provision.py` |
| `Scripts/core_helm/authentik_credentials.py` | `password show-password` and the admin accounts summary |
| `Scripts/installer/` | `noah.py install` and `noah.py web` (DESIGN.md U): `steps.py` is the list of commands, `checks.py` what is looked at before spending, `jobs.py` the detached jobs and the masking of secrets, `web/` the pages. A renamed CLI option must follow in `steps.py` (tested) |
| `container/` | `container/noah <command>`: `noah.py` in an image with every tool (U14-U16). Never publish a port, never copy the repository into the image |
| `Scripts/utils/unattended.py` | `ask`/`agree` (never call `click.prompt`/`confirm` directly), `emit`, the `.noah/lock` shared by every modifying command (`make_exclusive` in `noah.py`), `run_to_completion` |
| `Scripts/utils/history.py` | activity log (U19): a new modifying command goes in `make_exclusive` (`noah.py`) and in `TITLES` |
| `Scripts/env_init/` | `setup initialize`, `setup doctor`, Cloudflare wizard |
| `Ansible/bootstrap-k3s.yml` | phases 1 to 7 of `cluster bootstrap`; phase 1 runs `host-firewall` (nftables) outside AWS |
| `Ansible/deploy-garage.yml` | `garage nat` / `garage deploy`; roles `compute-nat`, `garage-*` |
| `Infra/aws/` | OpenTofu: `main.tf` (network, keys, inventory file), `spot.tf`, `security.tf`, `variables.tf`, `outputs.tf`; `launch-templates/` is reference only |
| `Infra/ovh/` | OpenTofu: security group, SSH key and one instance, and a Garage tier in the same project (`garage.tf`, H12, 2 nodes on a first apply, deployed on 1 January 2027, tests: `tofu -chdir=Infra/ovh test`); deployed once (27 December 2026) with the project's `default` group. Keep `ignore_changes = [image_id]` (a new image ID wipes the disk) and the explicit `security_group_ids` (the project's `default` group is open) |
| `clusters/production/` | the four Flux Kustomizations and `flux-system/` (written by `flux bootstrap`) |
| `gitops/apps/authentik_provisioner.py` | creates every Authentik provider and application; run by one Job per service |
| `gitops/apps-extra/stalwart/` | Stalwart; its configuration is the apply plan in `apply-plan-configmap.yaml` |
| `gitops/apps-extra/jitsi/` | Jitsi Meet (DESIGN.md J), optional; `jitsi_auth.py` turns an Authentik session into a Jitsi token |
| `gitops/infrastructure/crowdsec/` | CrowdSec and its WAF (DESIGN.md W), on by default, `setup gitops --without-crowdsec` leaves both out: a kustomize *Component* that also patches the HelmRelease of Traefik (plugin, middleware) |
| `Tests/` | pytest suite (`pytest.ini` excludes the `integration` and `cluster` markers) |
| `docs/` | Deployment Guide, Operations Guide, design record (`DESIGN.md`), index, `images/` (SVG diagrams) |
| `.noah/`, `Age/`, `Secrets/`, `Kube/`, `Infra/**/*.tfstate`, `infra-inventory.json` | local only, gitignored |

**`docs/DESIGN.md` is the design record**: every decision, test and verification
identifier cited in code comments (`G…`, `N…`, `H…`, `D…`, `T…`, `V…`, `Q…`), plus a map
of the sections they cite. The implementation specifications it replaces (`Garage.md`,
`cilium_sso.md`, `hebergement-ovh-baremetal.md`) were retired once implemented: a comment
citing `Specs/Garage.md §…` resolves there. A new decision, or a deviation found in
deployment, is recorded in `docs/DESIGN.md` in the same commit.

Specifications of work **not yet done** stay outside the repository, in `../Specs/`:
`Scaleway-OVH.md` (European OpenTofu targets; the OVHcloud compute node is written), `noah-bootstrap-network-tailscale.md`, and
`carte-etat-noah.md` (platform target architecture, source of the `D` decisions).

## Commands

```bash
python3 noah.py web | install            # guided installation (one real run, OVHcloud, finished by hand)
python3 noah.py uninstall                # machines, data, backups, DNS records; asks for the domain
python3 noah.py setup initialize         # venv, Age key, SOPS config, Cloudflare wizard (apt-only)
python3 noah.py garage admin init        # second Age identity, Garage admin secrets
python3 noah.py garage infra init|plan|apply|power|destroy --operator-cidr <ip>/32
python3 noah.py garage nat|deploy|provision|status --from-infra Infra/aws/infra-inventory.json
python3 noah.py setup gitops --domain example.com --node-ip <ip> [--profile minimal|full] [--with-<app>|--without-<app>]
python3 noah.py setup publish            # commits gitops/ only, pushes main
python3 noah.py setup export-keys cluster|storage <file>   # two files, never one (U11)
python3 noah.py cluster preflight --node <ip> [--node-ip <public ip>]   # host contract, read-only
python3 noah.py cluster bootstrap --operator-cidr <ip>/32 [--flux-branch <b>]   # required everywhere (F6); deploy-key token from $GITHUB_TOKEN
python3 noah.py cluster verify | status | welcome-mail | destroy
python3 noah.py flux sync | status | logs
python3 noah.py secrets canonical --show | apply | rotate --service <svc> [--apply]
```

## Gates

Local, before every commit:

```bash
NOAH_SKIP_ANSIBLE=true .venv/bin/python -m pytest Tests/ -q
.venv/bin/ruff check Scripts/ noah.py        # 201 pre-existing findings on main: do not add any
.venv/bin/bandit -r Scripts/ noah.py -ll
tofu -chdir=Infra/aws fmt -check             # same for Infra/ovh; and `tofu validate` after `tofu init`
ansible-lint Ansible/ || true
```

On GitHub, **CodeQL and GitGuardian** run on every pull request (repository settings, no
workflow file). There is no other CI, no `.github/`. Merges use `--squash`.

The `noah-reviewer` agent (`.claude/agents/`) runs the gates read-only on the current diff.

## Architecture: what the source does not make obvious

### Secrets are out of band, in two stores

- **Cluster store**: `Secrets/canonical-secrets.enc.yaml`, Age key `Age/keys.txt`,
  loaded by `canonical_store.py`. NOAH renders Kubernetes Secrets from it and
  `kubectl apply`s them directly (bootstrap role `app-secrets`, `secrets apply`,
  `secrets rotate --apply`). Never commit a secret; never add a `kind: Secret` or a
  plaintext value under `gitops/`. The compute node can read this store by design.
- **Garage administration store**: `Secrets/garage-admin.enc.yaml`, Age key
  `Age/garage-admin.txt` (node SSH key, `rpc_secret`, admin token, owner S3 key, cloud
  credentials, OpenTofu state passphrase). Never transmitted to any node. The canonical
  store raises `AdminSecretLeakError` on these keys: keep it that way.
- `sops_client.py` wraps `sops` behind typed exceptions (`SopsError` → …); new failure
  paths follow that pattern.

### Flux ordering lives only in `clusters/production/`

`dependsOn` chains the Kustomizations: infrastructure → cert-manager-issuers → apps →
apps-extra → network-policies (the Cilium default-deny baseline, always last). There is none under `gitops/`; the components inside a stage are unordered.
`${DOMAIN}`, `${NODE_PUBLIC_IP}` and the Stalwart DNS values are substituted by Flux
`postBuild` from ConfigMaps/Secrets seeded at bootstrap.

### Garage is isolated on purpose

Garage nodes sit in a private subnet, reachable only through the compute node as an SSH
jump host with a key the cluster never holds. Egress comes from NAT on the compute node
(`garage nat`, a bootstrap prerequisite). Cilium's `bpf.masquerade` must stay `false` or
that NAT silently stops. One S3 key per bucket; credentials are generated in the
canonical store, then imposed on Garage with `key import`. OpenTofu never connects to the
machines: the handover is `infra-inventory.json`, which must contain no secret (tested).

### Stalwart is configured through its API, not files

It keeps its settings in its datastore. The `stalwart-config` Job renders
`apply-plan-configmap.yaml` and runs `stalwart-cli apply`. Rules for editing the plan:

- **Bump `noah/apply-plan-revision`** in `provision-config-job.yaml` with every plan
  change, or Flux never re-runs the Job.
- `upsert` of an object can reset fields you omit: restate all fields (see
  `Application`).
- A `Custom` role set **replaces** the default user role: list `b` (User) next to `e`
  (System Administrator), or the account cannot receive mail.
- New listeners and `Application.oauthClientId` take effect only after a pod restart, which the Job does once per plan revision (`restart.yaml`).
- The mailbox address is the Authentik **email** claim. Authentik group names become
  Stalwart group principals (`admin` → `admin@<domain>`): a user email equal to a group
  name cannot sign in. That is why the Authentik bootstrap email is `akadmin@<domain>`.
- `:2525` is an unauthenticated in-cluster relay (no `hostPort`) used by Authentik and
  Nextcloud; it is exempt from spam filtering. Rules are keyed on the port, never on the
  client address (all external traffic arrives SNATed to a pod address).

### venv bootstrap

`noah.py` re-execs itself under `.venv/bin/python3` and prepends `.venv/bin` to `PATH`,
so subprocesses find `ansible-playbook`. Scripts run outside `noah.py` need
`PYTHONPATH=$PWD` to import `Scripts.*`.

## Where versions are pinned

| Component | Version | Pinned in |
|---|---|---|
| K3s | v1.30.5+k3s1 | `Ansible/bootstrap-k3s.yml` (`k3s_version`, three plays); `--k3s-version` overrides |
| Helm charts | ranges `>=floor <next-major`; **Cilium `<1.21.0`** while the host firewall is on (DESIGN.md F12) | `gitops/**/helmrelease.yaml` |
| Flux | v2.10.2 | `clusters/production/flux-system/gotk-components.yaml`, regenerated by `flux bootstrap` with the CLI that the `flux-bootstrap` role installs (latest, **unpinned**) |
| Cilium CLI on the node | latest stable, **unpinned** | `Ansible/roles/cilium-preflight/tasks/main.yml` |
| Garage | v1.0.1 | `Ansible/roles/garage-install/defaults/main.yml` |
| Stalwart / stalwart-cli | v1.4.0 / 2.0.2 | `gitops/apps-extra/stalwart/statefulset.yaml`, `provision-config-job.yaml`, and `backup/stalwart/cronjobs.yaml` (same server version, tested) |
| Nextcloud's PostgreSQL / Redis | 17.12-trixie / 8.10.5-trixie (backup jobs: `postgres:17.11-trixie`, same major version) | `gitops/apps-extra/nextcloud/{database,redis}.yaml` |
| Jitsi (four images, one tag) | stable-11653 | `gitops/apps-extra/jitsi/{prosody,jicofo,jvb,web}.yaml` |
| coturn | 4.19.2-r0 | `gitops/apps-extra/jitsi/jvb.yaml` |
| CrowdSec | chart `>=0.24.3 <0.25.0`; Traefik plugin v1.8.5, vendored | `gitops/infrastructure/crowdsec/` (the plugin's SHA-256: `Tests/test_crowdsec.py`) |
| Provisioning Job image | `python:3.12-slim` | `gitops/**/provision*-job.yaml` |
| OpenTofu / AWS provider | ≥ 1.10 / ≥ 5.86.0 (lock: 6.73.0) | `Infra/aws/main.tf`, `Infra/aws/.terraform.lock.hcl` (committed) |
| Python dependencies | floors | `Scripts/utils/requirements.txt` |
| Tools of the container (kubectl, sops, age, tofu, flux) | fixed, with SHA-256 | `container/Containerfile`, `tools.sha256`; Flux must match the cluster (tested); Python: `requirements.lock`, command in `requirements.in` |

When you bump a version, update the table in the main README too (for Flux, also the
badge at the top of the README).

## Pitfalls already paid for

- **EC2 descriptions**: security group rule descriptions accept only
  `a-zA-Z0-9. _-:/()#,@[]+=&;{}!$*`. No em dash, no `§`: the apply fails half-way.
- **`garage infra`** passes `~/.ssh/id_ed25519.pub` as the compute key: on machines created
  with another one, export `TF_VAR_compute_ssh_public_key` or the plan replaces them.
- **An EC2 instance cannot reach its own Elastic IP.** Anything running on the node must
  use `127.0.0.1` or the private IP (Cilium `k8sServiceHost` is `127.0.0.1`); anything
  run from the workstation uses the public address (kubeconfig, `cluster verify`).
- **Testing a branch on a live cluster**: `--flux-branch` moves only `flux-system`;
  `noah-source.yaml` hardcodes `main`, and `flux bootstrap` commits `gotk-sync.yaml` to
  the tracked branch. Both, plus any test-only opt-in, must be reverted before merging,
  **on a separate merge branch**: reverting on the branch the cluster tracks makes Flux
  prune live workloads.
- `Tests/test_gitops.py::TestAppsExtraWiring` fails while Stalwart is left out of
  `gitops/apps-extra/kustomization.yaml`. Expected on a test branch, never on `main`.
- **Flux stuck for 30 minutes** on the health checks of an older revision:
  `kubectl -n flux-system rollout restart deploy/kustomize-controller`.
- **Garage v1.0.1** rejects the streaming checksums of recent S3 clients ("Invalid
  content sha256"); with the AWS CLI set `AWS_REQUEST_CHECKSUM_CALCULATION=when_required`.
- **DNS records outlive `destroy`**: external-dns deletes only while it runs. Clean the
  Cloudflare zone, or the records point at a released Elastic IP.
- `setup initialize` is apt-only; the Ansible roles are apt-only too.
- **Targets outside AWS** (`docs/DESIGN.md`, decisions H): deployed once
  on OVHcloud, never on a physical machine. `cluster bootstrap` turns the host firewall on unless the
  AWS inventory exists, and then requires `--operator-cidr`. Two hypotheses of the role
  are unverified (Q3: pods reach the host via `cilium_host`/`cilium_net`/`lxc*`; Q8: the
  `systemd-run` rollback timer survives the SSH session): check them on the next cluster.
  The table does not filter `hostPort`/`NodePort` (eBPF, before netfilter): never add a
  `NodePort` or `LoadBalancer` Service (`Tests/test_host_firewall.py` T5).
- **Cilium host firewall** (`docs/DESIGN.md` F1-F13) is on and **enforced**, like the baseline. A host policy
  (CCNP with `nodeSelector`) belongs in `gitops/network-policies/` only: one landing alone,
  in an earlier stage, closes everything it does not open (TF10). Anything it opens must
  also be open in the nftables table `inet noah_host` (TF5). Stalwart's mail host policy
  is toggled by `setup gitops` in `network-policies/kustomization.yaml`
  as well as `apps-extra/`; Jitsi's, and Nextcloud's pod policy, the same way. QH9, QH1, QH3, QH5, QH13 were checked in audit on AWS
  (6 December 2026, DESIGN.md open items). No HTTP rule in any policy while it is on: Envoy
  runs on the host, and the host firewall drops the pod's reply (deviation 9).
- **CrowdSec**: if its plugin, middleware or Secret is missing, Traefik answers 404 on
  **every** site (measured). They are toggled together; never list one without the others.
- **Topology C** (machine behind a router): the public address must be fixed, the router
  forwards 80/443 (and mail), and the host usually cannot reach its own public address;
  the hairpin workarounds (CoreDNS rewrite, `/etc/hosts`, local probes) stay on every target.
- The Cilium pod CIDR is `10.42.0.0/16`, set identically in the `cilium-preflight` role
  and the Cilium HelmRelease (the chart default `10.0.0.0/8` contains the AWS VPC). It
  cannot change on a live cluster, and no infrastructure prefix may overlap it.

## Documentation

`README.md` (overview, How it works), `docs/DEPLOYMENT_GUIDE.md`, `docs/OPERATIONS_GUIDE.md`,
`Infra/README.md`, `docs/README.md` (index and writing conventions). A behaviour change
updates the matching guide, and the diagram in `docs/images/` if it shows that
behaviour, in the same commit. Diagrams are hand-written SVG in one style (see
`docs/README.md`); render them to check (`magick file.svg out.png`).

## Environment variables

| Variable | Purpose |
|---|---|
| `NOAH_ROOT_DIR` | Override repo root (default: cwd) |
| `AGE_KEY_FILE` | Age private key path (default: `Age/keys.txt`) |
| `NOAH_SKIP_ANSIBLE` | Skip Ansible execution in tests |
| `NOAH_DISABLE_SOPS` | Store secrets in plaintext (dev/test only) |
| `NOAH_DOMAIN` | Default domain for CLI commands |
| `GITHUB_TOKEN` / `GIT_TOKEN` | Git provider token for deploy key registration |
| `AUTHENTIK_BOOTSTRAP_TOKEN` | Enables the live checks of `noah test headlamp/cilium` |
| `NOAH_NON_INTERACTIVE` / `NOAH_EVENTS` | Same as `noah.py --non-interactive` / `--events` |
| `TF_VAR_*` | OpenTofu inputs not supplied by the wrapper (another compute SSH key, `mail_enabled`, `mail_ptr_domain`) |

## Tooling in `.claude/`

- `agents/noah-reviewer.md`: read-only review of the current diff against the gates and
  invariants.
- `skills/external-tools/`: `gh` and `aws` conventions and safety rules.
- `.mcp.json`: AWS MCP servers (documentation, EKS, pricing). Not auto-loaded; start with
  `claude --mcp-config .claude/.mcp.json`.
