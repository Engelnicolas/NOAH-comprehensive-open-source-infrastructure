# NOAH Operations Guide

**Version 0.9.0** — day-2 operations for a running cluster. For first-time
installation see the [Deployment Guide](DEPLOYMENT_GUIDE.md).

---

## Contents

1. [The GitOps model](#the-gitops-model)
2. [Anatomy of `gitops/`](#anatomy-of-gitops)
3. [Secrets](#secrets)
4. [Garage object storage](#garage-object-storage)
5. [Backups](#backups)
5. [Mail (Stalwart)](#mail-stalwart)
6. [Video meetings (Jitsi)](#video-meetings-jitsi)
7. [Network baseline](#network-baseline)
8. [Host firewall](#host-firewall)
9. [CrowdSec](#crowdsec)
9. [Common operations](#common-operations)
10. [SSO](#sso)
11. [Scaling to HA](#scaling-to-ha)
12. [DNS day-2](#dns-day-2)
13. [Disaster recovery](#disaster-recovery)
14. [Command reference](#command-reference)

---

## The GitOps model

Git is the source of truth for every **non-secret** manifest. FluxCD's
controllers run inside the cluster, poll the repository (default every
10 minutes), and apply the result. For these manifests **you don't
`kubectl apply` in production — you `git push`.**

```bash
# Edit a manifest, then:
git add gitops/ && git commit -m "infra: bump cilium values" && git push
python3 noah.py flux sync     # optional — Flux picks it up within the interval anyway
```

Secrets are the one exception — they are delivered out-of-band, never via Git
(see [Secrets](#secrets)).

---

## Anatomy of `gitops/`

```
gitops/
├── infrastructure/
│   ├── cilium/                 # CNI + Hubble + Cilium Ingress (kube-system)
│   ├── cert-manager/           # cert-manager controller
│   ├── cert-manager-issuers/   # letsencrypt-prod / -staging ClusterIssuers
│   ├── external-dns/           # Cloudflare DNS sync
│   ├── coredns/                # cluster DNS overrides
│   ├── crowdsec/               # attack detection on the web traffic, WAF — on by default
│   └── traefik/                # ingress controller (hostPort, 80/443)
├── apps/
│   ├── authentik/              # SSO (HelmRelease; secrets applied out-of-band)
│   ├── headlamp/               # cluster UI (OIDC via Authentik)
│   └── cilium-auth/            # Cilium GUI (Hubble UI) ingress + Authentik forward-auth
├── apps-extra/
│   ├── nextcloud/              # file sync & share (OIDC via Authentik) — optional
│   ├── jitsi/                  # video meetings (Jitsi Meet) — optional
│   └── stalwart/               # mail server (SMTP/IMAP/JMAP) — optional
└── network-policies/           # default-deny + allows, applied last (see Network baseline)
```

The Flux reconciliation root lives at the repo root in `clusters/production/`
(`infrastructure.yaml`, `cert-manager-issuers.yaml`, `apps.yaml`,
`apps-extra.yaml`, `network-policies.yaml`, `noah-source.yaml`). Order is enforced with `dependsOn`:

```
external-dns → cert-manager → cilium → traefik
            → authentik → cilium-auth
                        → headlamp
                        → apps-extra (nextcloud, stalwart, jitsi: those chosen)
                                    → network-policies (always last)
```

Nextcloud, Stalwart and Jitsi are optional: `setup gitops --profile minimal|full`, adjusted
by `--with-<app>` / `--without-<app>`, lists them in `gitops/apps-extra/kustomization.yaml`
(see [Choose a profile](DEPLOYMENT_GUIDE.md#choose-a-profile)). To add one to a running
cluster: `setup gitops --with-<app>`, `secrets apply`, then push. Once the cluster is
deployed, `setup gitops` refuses to leave out Nextcloud or Stalwart. **Do not remove their
entry by hand either**: `apps-extra` reconciles with `prune: true`, so Flux would delete the
namespace and everything in it.

---

## Secrets

<p align="center">
  <img src="images/secrets.svg" alt="Cluster secrets are encrypted to the cluster Age key and applied out of band; Garage administration secrets are encrypted to a second Age key that never reaches any node; both identities are escrowed offline on separate media; Git holds no secret." width="100%">
</p>

The single source of truth is the SOPS/Age-encrypted
`Secrets/canonical-secrets.enc.yaml`. `Scripts/security/canonical_store.py`
loads and saves it; `Age/keys.txt` holds the private key that decrypts it.

**Secrets are never committed to Git and are not reconciled by Flux.** NOAH
renders Kubernetes Secret manifests from the canonical store and applies them
directly to the cluster:

1. **At bootstrap** — the `app-secrets` Ansible role `kubectl apply`s the
   rendered manifests (`gitops_init.render_app_secret_manifests`) right after
   Flux is installed, before Flux reconciles the namespaces.
2. **On demand** — `noah secrets apply` re-renders from the store and applies
   to the running cluster.
3. **On rotation** — `noah secrets rotate --service <svc> --apply` rotates the
   value in the store and pushes it to the cluster in one step.

Because these Secrets are unmanaged by Flux, they are **not** pruned or
drift-corrected — re-run `secrets apply` to re-sync after a manual change.

Authentik picks up a changed value automatically (Flux watches its
`authentik` values Secret via `valuesFrom`). Env-mounted consumers (Headlamp,
external-dns, cert-manager) read their Secret at startup, so restart them after
a rotation, e.g. `kubectl rollout restart deploy -n headlamp`.

> **Back up `Secrets/canonical-secrets.enc.yaml` *and* `Age/keys.txt`
> offline.** Together they are the only copy of your secret material; the
> generated values are unrecoverable if both are lost.

### Rotating a secret

```bash
# Rotate in the store and push to the cluster in one step — no git, no re-bootstrap:
python3 noah.py secrets rotate --service authentik --apply

# Rotate the Authentik admin password specifically:
python3 noah.py password new
python3 noah.py secrets apply
```

Inspect the store (read-only):
```bash
python3 noah.py secrets canonical --show
python3 noah.py secrets validate
```

---

## Garage object storage

Garage is the **one component that runs outside the cluster**, on machines the
compute node cannot reach. That is not a deployment detail: it is what makes
the ZFS-snapshot immutability strategy worth anything. Operate it as if that
separation were the feature, because it is — a Garage reachable from the
compute node works perfectly and protects nothing.

Specification: [`Specs/Garage.md`](../../Specs/Garage.md).
Infrastructure: [`Infra/README.md`](../Infra/README.md).

### The three secret domains

| Domain | Contents | Store | Readable from the compute node |
|---|---|---|---|
| **Cluster** | application secrets, **S3 consumption keys** | `Secrets/canonical-secrets.enc.yaml` | **yes, by design** |
| **Garage administration** | node SSH key, `rpc_secret`, admin token, `owner` S3 key, cloud provider credentials, OpenTofu state passphrase | `Secrets/garage-admin.enc.yaml` | **no** |
| **Escrow** | offline copies of both identities | out of the repository | — |

The cluster's Age key is handed to the compute node as the `sops-age` Secret in
`flux-system`, so **everything in the canonical store is readable from that
node** — by anyone with `cluster-admin`, a container escape, or root. The S3
consumption keys are there on purpose: being read by the cluster is what they
are for, and their compromise is an accepted risk covered by the ZFS snapshots,
precisely because Garage cannot grant write without granting delete.

Everything that grants access to the Garage **machines** lives in the second
store, encrypted to `Age/garage-admin.txt` — an identity that is **never
transmitted to any node**. The canonical store refuses those keys outright; it
is not a convention, it is a `AdminSecretLeakError`.

```bash
python3 noah.py garage admin init           # creates Age/garage-admin.txt
python3 noah.py garage admin show           # names only, never values
python3 noah.py garage admin show --field rpc_secret
```

> **Escrow — back up `Age/garage-admin.txt` OFFLINE, separately from
> `Age/keys.txt`.** Two identities, two backups, and they must not travel
> together: a single medium holding both recreates in the storage cupboard
> exactly the separation the code maintains. Losing this one makes every Garage
> administration secret unrecoverable — and `Age/keys.txt` cannot decrypt it,
> which is the whole point.

### What must never happen

| Never | Why |
|---|---|
| Put `rpc_secret`, the admin token or the node SSH key in the canonical store | Delivers the storage tier along with the compute node; cancels the immutability strategy |
| Give Garage and the cluster the same SSH key | Same effect, without any other thing going wrong. `noah garage deploy` refuses it |
| Copy the administration SSH key onto the compute node "for jump-host convenience" | `ssh -J` needs nothing on the hop but a running sshd: it *carries* the connection, it does not hold the key |
| Attach an instance profile to a Garage node | Puts stealable credentials back on the storage tier, with IMDS as the way to steal them |
| Set `bpf.masquerade: true` on Cilium | eBPF host routing bypasses netfilter, the masquerading rule stops applying, and the Garage nodes lose egress **with no message at all** |
| Serve S3 in the clear without deciding to | `--no-tls` exists and is explicit. A silent default is the failure this project already fixed once |

### Deploying

```bash
# 0. machines (cloud target only — see Infra/README.md)
python3 noah.py garage infra apply --operator-cidr 203.0.113.4/32

# 1. egress routing on the compute node — A BOOTSTRAP PREREQUISITE
python3 noah.py garage nat --from-infra Infra/aws/infra-inventory.json

# 2. ZFS, binary, configuration, cluster formation
python3 noah.py garage deploy --from-infra Infra/aws/infra-inventory.json

# 3. buckets and S3 keys
python3 noah.py garage provision --from-infra Infra/aws/infra-inventory.json

# 4. deliver the S3 credentials to the cluster (existing out-of-band channel)
python3 noah.py secrets apply

python3 noah.py garage status --from-infra Infra/aws/infra-inventory.json
```

On physical machines, write `infra-inventory.json` by hand (see
`Infra/baremetal/`) and skip step 1 with `--skip-nat`, or pass `--nodes a,b`
directly.

**Step 1 is blocking and it does not show.** Where the Garage nodes sit in a
private subnet they have *no egress at all* until the compute node routes for
them, and steps 2 and 3 then fail by **hanging** rather than by refusing.

### Buckets and keys

| Bucket | Consumer | Key in the store | Delivered to the cluster |
|---|---|---|---|
| `nextcloud-objects` | Nextcloud primary storage | `garage-nextcloud` | namespace `nextcloud` |
| `pg-wal` | CNPG / Barman | `garage-pgwal` | namespace `cnpg-system` |
| `logs` | VictoriaLogs / Loki | `garage-logs` | namespace `observability` |
| `backups` | restic, see [Backups](#backups) | `garage-backup` | namespaces `authentik`, `nextcloud`, `stalwart` |
| `git-mirror` | GitOps mirror | `garage-gitmirror` | **no manifest** — consumed outside the cluster |

**One key per bucket, never a shared key.** Garage distinguishes only
read / write / owner: granting write grants deletion. Per-key partitioning
limits the blast radius; it does not cancel it — that is what the snapshots
are for.

`garage-gitmirror` deliberately has no Kubernetes Secret: the mirror is
produced by the backup tooling from the operator workstation, not by a pod.

**The credentials are generated by NOAH and imposed on Garage**, never the
reverse. `garage key import` accepts an imposed id and secret, so the store
stays the source of truth and no secret can become unreadable after creation.
A Garage rebuilt from nothing re-imports the same credentials from the restored
store — which is what makes destroying and rebuilding the platform safe.

Re-running `garage provision` creates no duplicate key and modifies no bucket.

**Rotating an S3 key is not automated yet.** It is a two-sided sequence —
regenerate in the store, re-import, re-grant on the bucket, remove the old key —
that `secrets rotate` cannot orchestrate on its own. Planned for lot 10 with
`backup` / `restore`.

### Going from two nodes to three

The development topology is **two nodes, replication factor 2**; production is
**three nodes, factor 3**. Two nodes are enough to reproduce CRDT resurrection
and coordinated rollback — the mechanism the immutability strategy depends on —
without immobilising three machines.

**What two nodes do not give you: production quorum arithmetic and tolerance to
losing a node.** At factor 2 the write quorum is 2, so **losing one node stops
writes**. That is acceptable while validating a mechanism and unacceptable in
production. These are availability properties, not integrity ones — but they
must be settled before any client deployment.

Moving to three is a change of inventory and of `garage layout assign`, not a
rewrite. **The replication factor is never entered: it is derived from the
number of nodes** (a factor above the node count would only be refused by
`layout apply`, after `garage.toml` had already been written to every machine).

```bash
# 1. a third machine, in the SAME availability zone as the other two
python3 noah.py garage infra apply --operator-cidr <cidr> --node-count 3

# 2. redeploy: zones become site-a, site-a, site-b and the factor becomes 3
python3 noah.py garage deploy --from-infra Infra/aws/infra-inventory.json

# 3. check the layout converged with no divergence
python3 noah.py garage status --from-infra Infra/aws/infra-inventory.json
```

Also required before production, and not delivered by moving to three nodes:

- **two disks per Garage node**, ZFS mirror. Snapshots are local and Garage does
  not replicate them; the development single-disk shortcut would destroy the
  point of the mirror;
- **GA kernel, never HWE** — a kernel ahead of OpenZFS support makes the pool
  unreachable at the next reboot. `garage deploy` refuses any kernel outside the GA
  series of the release (DESIGN.md H11). On AWS, where the image's default
  `linux-aws` kernel is rolling, it pins the GA series (`linux-aws-7.0`) first;
- a **real TLS certificate** in front of the S3 API; the role generates a
  self-signed one, which encrypts the segment but authenticates nothing.

> Do not confuse the **Garage zones** (`site-a` / `site-b`, internal placement
> labels) with the **cloud availability zone**, which is single by
> construction: an EBS volume is bound to its zone and a stopped Spot instance
> restarts in its own, so spreading the machines would silently break the
> ability of a node to find its pool again.

---

## Backups

Every day, from 01:10 UTC: the databases of Authentik and Nextcloud, Nextcloud's files, and all of
Stalwart. Kept: the last 4, then 7 daily, 4 weekly and 6 monthly. Decisions: `DESIGN.md`, B.

On by default once Garage is deployed **with TLS**; `--without-backups` leaves them out:

```bash
python3 noah.py garage provision --from-infra Infra/<target>/infra-inventory.json
python3 noah.py setup gitops --domain your-domain.com
python3 noah.py secrets apply      # BEFORE the push: the Jobs need these Secrets
git add gitops clusters && git commit -m 'feat: enable backups' && git push
```

Replay `garage provision` and `secrets apply` after rebuilding a Garage node: its address
and certificate change.

```bash
python3 noah.py backup run nextcloud                         # now, and wait
python3 noah.py backup list nextcloud                        # last success, snapshots
python3 noah.py backup restore nextcloud --snapshot 834e4bdf # stops the application
```

A failed restore leaves the application stopped and Flux suspended; fix the cause and run it
again. After restoring Nextcloud, run `occ files:scan --all`. To restore on a new machine:
bootstrap with the **same** canonical store, wait for convergence, then restore Authentik
first.

**Moving an existing Nextcloud to the official database image** (`DESIGN.md` D21). A new
platform is not concerned. The new database starts empty and a backup fills it. What is
changed in Nextcloud between steps 1 and 5 is lost: warn the users.

1. `python3 noah.py backup run nextcloud`.
2. Hold the chart back, so that it does not switch to an empty database:

   ```bash
   kubectl -n nextcloud patch helmrelease nextcloud --field-manager=flux \
     --type=merge -p '{"spec":{"suspend":true}}'
   ```
3. Merge. Flux creates `nextcloud-db` and `nextcloud-redis`; wait until both are ready.
4. `python3 noah.py backup restore nextcloud`, which loads the new database.
5. Resume the chart with `"suspend":false`. Nextcloud restarts on the new database.

The volumes `data-nextcloud-postgresql-0` and `redis-data-nextcloud-redis-*` stay: delete
them by hand once Nextcloud has proved itself.

> **The backup passwords exist only in `Secrets/canonical-secrets.enc.yaml`.** Without that
> file and `Age/keys.txt`, kept offline, the backups are unreadable. They are never rotated:
> `secrets rotate --service backup` is refused.

**Alert.** Every day at 07:00 UTC, a check mails `akadmin@<domain>` when an application has no
backup from the night, whether it failed or never started, and again each morning until one
succeeds. It goes through Stalwart: no alert without Stalwart, or while it is down, and a
silent mailbox is not a proof. Check by hand now and then with `backup list`.

### Snapshots, when the backups themselves were deleted

The cluster holds the S3 key of the backups, so whoever controls it can delete them. Each
Garage node therefore takes a ZFS snapshot every day at 03:00 UTC, which no S3 key reaches,
and keeps the last 30. `garage deploy` installs them; `garage status` shows, per node, how
many there are, the last one, and how full the disk is. Check it: no mail alerts on them. What is
deleted from Garage uses the disk for 30 days, and a full disk stops writes.

Going back to one brings **all of Garage** to that day, every bucket, and destroys the later
snapshots. First cut the intruder off. Then, with the same name on **every** node:

```bash
sudo zfs list -t snapshot                     # choose a day
sudo systemctl stop garage                    # on every node, before the next line
sudo zfs rollback -r rpool/meta@noah-<date> && sudo zfs rollback -r rpool/data@noah-<date>
sudo systemctl start garage                   # once every node is rolled back
```

Reading a deleted object back from a snapshot was checked on 1 January 2027, in a copy of
Garage cut off from the network. The rollback above has **not been tried** (V2).

## Mail (Stalwart)

Stalwart is optional (`setup gitops --with-stalwart`); first-time prerequisites (ports,
PTR, outbound 25, the one restart) are in the
[Deployment Guide](DEPLOYMENT_GUIDE.md#mail-prerequisites-stalwart).

**Giving someone a mailbox.** Create the user in Authentik with the email
`<name>@<domain>`. The mailbox appears in Stalwart the first time they sign in (web
interface, IMAP or JMAP); mail sent to them before that bounces. They
sign in at `https://mail.<domain>/account/` with that address.

**Role addresses.** `postmaster@<domain>` and `abuse@<domain>` are mailing lists
delivering to `akadmin@<domain>`, declared in the apply plan. DMARC sends its aggregate
reports to `postmaster@`.

**DMARC policy.** The record is published with `p=none`: receivers report but do not
filter. Once a message to Gmail and to Outlook shows `spf=pass`, `dkim=pass` and
`dmarc=pass` in `Authentication-Results`, and aggregate reports arrive without alignment
failures, set `p=quarantine` in `gitops/apps-extra/stalwart/dns-records.yaml` in a
separate commit (`docs/DESIGN.md` M2).

**MTA-STS and TLS reports.** Stalwart generates the MTA-STS policy (`mode: testing`)
and serves it at `https://mta-sts.<domain>/.well-known/mta-sts.txt`; the `_mta-sts`
record announces it, and `_smtp._tls` sends TLS failure reports to `postmaster@`.
When the policy changes (mode, MX), change the `id` of the `_mta-sts` record in
`dns-records.yaml` in the same commit, or senders keep the cached policy for `max_age`.
Move to `enforce` only after the reports show no TLS failure (`docs/DESIGN.md` M5).

**Changing the configuration.** Stalwart's settings live in its datastore and
are applied by the `stalwart-config` Job from the plan in
`gitops/apps-extra/stalwart/apply-plan-configmap.yaml`. Flux re-creates that Job
only when the Job itself changes, so **every edit of the plan must also bump
`noah/apply-plan-revision`** in `provision-config-job.yaml` — otherwise the new
plan is silently never applied. The Job then restarts Stalwart, once per revision:
expect a mail interruption of about a minute.

**Notifications.** Authentik (`authentik.email` values) and Nextcloud
(`mail.config.php`) send their mail through an in-cluster relay listener of
Stalwart on port **2525**, published only by the `stalwart` ClusterIP Service
(no `hostPort`). On that port alone Stalwart accepts mail without
authentication and relays it; the rules are keyed on the port, not on the
client address, because external connections reach Stalwart masqueraded
behind a pod-network address. Consequences:

- any pod in the cluster can send mail through the relay;
- relay mail is not spam-filtered (like authenticated submission); otherwise
  notifications from our own domain fail SPF/DMARC and land in Junk;
- the public port 25 still refuses to relay (`5.1.2 Relay not allowed`);
- the relay answers only after Stalwart has restarted once following its first
  configuration run (see the Deployment Guide).

Test it:

```bash
kubectl -n authentik exec deploy/authentik-worker -- ak test_email <address>
```

**Web UI behind the ingress.** The plan sets `clientIpSource` and allow-lists
the pod network (`10.42.0.0/16`, set in the Cilium HelmRelease). Without it, Stalwart
attributes every web request to the ingress controller pod, and the first
Internet scanner gets that pod banned — the web UI then answers 502.

**Web interface sign-in (`/account/`, `/admin/`).** The plan sets
`Application.oauthClientId` to the `stalwart` Authentik client, which is a
**public** client (PKCE, no secret) registered with the two web interface
callbacks (`/admin/oauth/callback`, `/account/oauth/callback`). The user types
an address, the web interface discovers the provider for its domain
(`/api/discover/<address>`) and sends the browser to Authentik with that
address as `login_hint`. Like the relay listener, the client id only reaches
the served pages after a Stalwart restart following the first plan run.

**The mailbox address is the Authentik email.** Stalwart's OIDC directory
reads the `email` claim, so a user's mailbox is exactly the address set on
their Authentik account. That is also what makes the web sign-in work (the
typed address, passed as `login_hint`, identifies the user in Authentik) and
what makes mail Authentik sends to a user land in their mailbox. Consequences:

- to give someone a NOAH mailbox, set their Authentik email to
  `<name>@<domain>`; a user whose Authentik email is elsewhere (Gmail, …) has
  no mailbox;
- the bootstrap admin is `akadmin@<domain>` (`bootstrap_email`), not
  `admin@<domain>`;
- **Authentik group names become Stalwart group principals** (`claimGroups`):
  the `admin` group occupies `admin@<domain>`. A user whose email equals
  `<group name>@<domain>` cannot sign in ("Account ID from directory does not
  correspond to a user account") — keep group names and mailbox names apart.

> **Known limit — client addresses on the mail ports.** The mail ports are
> `hostPort`s, and connections reach Stalwart source-NATed to a pod-network
> address. Stalwart therefore never sees the real sender address on SMTP/IMAP:
> SPF checks on inbound mail and automatic IP bans cannot work there. Fixing it
> needs `hostNetwork` or the PROXY protocol; not done yet.

---

### Upgrading a platform that runs Stalwart v0.16

Stalwart v1 cannot open the data of v0.16. A new platform is not concerned. On an
existing one, v0.16 must not start again on migrated data: it writes to it before
failing (seen on 1 January 2027). In order:

1. `python3 noah.py backup run stalwart`.
2. Suspend `flux-system` and `apps-extra` **before** merging. Use
   `--field-manager=flux`: Flux undoes a plain `kubectl patch`.

   ```bash
   kubectl -n flux-system patch kustomization flux-system apps-extra \
     --field-manager=flux --type=merge -p '{"spec":{"suspend":true}}'
   kubectl -n stalwart scale statefulset stalwart --replicas=0
   ```
3. In a temporary pod (user 2000, volume `data-stalwart-0`), run
   [`stalwart-migrate`](https://stalw.art/docs/install/upgrade/from-0-16/quick-guide/)
   `prepare`, then `run --final`, into a folder **outside** the old store. Answer the
   OpenID Connect question with the values of the plan (`acceptedAudiences`,
   `unscopedTokens`). Check that `verify --full` finds no mismatch.
4. Replace the content of the volume with the new store, files at its root.
5. Merge, resume both Kustomizations (`"suspend":false`), and start the server once with
   `STALWART_UPDATE_ROLE_PERMISSIONS=true`, so that the roles get the new permissions.

Backups made with v0.16 can only be restored with v0.16.

## Video meetings (Jitsi)

Part of the `full` profile. To enable it on a running cluster:

```bash
python3 noah.py setup gitops --domain your-domain.com --with-jitsi
python3 noah.py secrets apply        # delivers the jitsi-app Secret, before the push
git add gitops/ && git commit -m 'feat: enable Jitsi' && git push
```

UDP 10000 and TCP 5349 must reach the node: `TF_VAR_meet_enabled=true` with `garage infra apply`
(AWS, OVHcloud), and `cluster bootstrap` again where the nftables host firewall is
installed. `--without-jitsi` removes it; nothing is lost, it stores nothing.

**Organising.** Open `https://meet.<domain>/<room>` and sign in: same account as Nextcloud
and mail, and no password to type if a session is already open. Every Authentik user may
organise; to restrict that, bind a policy to the `jitsi` application in Authentik.
**Guests** open the same link without an account and wait until an organiser is there; the
sign-in button of the waiting window is for organisers only.

**Networks that block UDP** go through the relay on TCP 5349 (TLS), chosen by the browser
on its own. To force it for a test, add `#config.webrtcIceUdpDisable=true` to the link.

Limits: a network that lets out port 443 only cannot join, no recording, and a restart of
the node ends the meetings in progress. Do not enable it for a client if the network
baseline was put back in audit (`docs/DESIGN.md`, section J).

After `secrets rotate --service jitsi` and `secrets apply`, delete the pods of the `jitsi`
namespace: they read the Secret at startup.

---

## Network baseline

`gitops/network-policies/` holds a cluster-wide **default-deny** and one explicit allow
per legitimate flow (Cilium policies). It is reconciled by its own Flux Kustomization,
`network-policies`, which depends on every other one: it is always the last thing to
land. Stalwart's policies ship with `gitops/apps-extra/stalwart/` instead, so they exist
only when Stalwart does.

The same policies give Hubble its layer-7 view of DNS: DNS flows appear in the Cilium GUI
(`https://cilium.<domain>`) because the allows route them through Cilium's DNS proxy.
HTTP flows are seen at L4 only: no HTTP rule remains while the host firewall is on
(`docs/DESIGN.md` deviation 9).

### Enforcement, and going back to audit

The baseline ships **enforced** (`policyAuditMode: false` in
`gitops/infrastructure/cilium/helmrelease.yaml`): what no policy allows is dropped. To
observe a new application first, go back to audit (`policyAuditMode: true`: verdicts are
logged, nothing is dropped), let it run 24 to 48 hours under real use (SSO login, certificate renewal, a
Flux reconciliation, a Nextcloud upload), then look at what enforcement would drop:

```bash
kubectl -n kube-system exec ds/cilium -- hubble observe --verdict AUDIT --type policy-verdict -f
```

Check first that the default-deny bites: an audit with no `AUDIT` verdict at all usually
means an inert policy, not a complete one. From a throwaway pod,
`curl https://example.com` must show up as an `AUDIT` verdict.

Every legitimate flow reported there needs an allow in `gitops/network-policies/`
before going further. To change mode, commit the value and push, then restart the agents
once Flux has applied it, since they read it at startup only. Keep the provider console
open: the same setting covers the node, SSH included.

```bash
kubectl -n kube-system rollout restart ds/cilium
kubectl -n kube-system rollout status ds/cilium
```

Then confirm nothing legitimate is dropped:

```bash
kubectl -n kube-system exec ds/cilium -- hubble observe --verdict DROPPED -f
```

> **Never switch modes with `cilium config`.** The HelmRelease owns that setting and
> restores the committed value at its next reconciliation, which would move the
> cluster into enforcement in the middle of an audit.

### Rollback

From least to most drastic:

```bash
git revert <commit that set policyAuditMode: false>     # back to audit, then restart the agents
flux suspend kustomization network-policies              # freeze the current state
flux delete kustomization network-policies               # prune every policy
```

### Editing the policies

- **A policy targets the pod port, never the Service port.** `hubble-ui` is 8081 (not
  80), `authentik-server` 9000, `headlamp` 4466. A wrong port raises no error: the
  allow matches nothing and the flow is silently dropped. Check with
  `kubectl -n <ns> get pod -l <selector> -o jsonpath='{.items[0].spec.containers[*].ports[*].containerPort}'`.
- **A change that adds a data path ships its allow in the same change**, otherwise it
  breaks at its first reconciliation under enforcement.
- **Never allow** `169.254.169.254` (cloud metadata), nor ports 22, 3901 and 3903
  towards the Garage segment: their absence is the protection.
- Stalwart's relay on 2525 has no authentication; its allow list (Authentik, Nextcloud)
  is its only protection. Do not widen it.

`pytest Tests/test_network_policies.py` checks these invariants without a cluster.

---

## Host firewall

Outside AWS, `cluster bootstrap` installs the `host-firewall` role
(`Ansible/roles/host-firewall/`): table `inet noah_host`, input dropped by default, 22 and
6443 from the operator prefix only. What it is and why: [Deployment Guide → Host
firewall](DEPLOYMENT_GUIDE.md#host-firewall).

| On the node | What it is |
|---|---|
| `/etc/nftables.d/noah-host.nft` | the confirmed rules, loaded at boot |
| `noah-host-firewall.service` | the oneshot unit that loads them (deliberately not `nftables.service`, whose `flush ruleset` would wipe the K3s and Cilium rules) |
| `noah-host-firewall-rollback.timer` | exists only during a change, between loading new rules and confirming them |

### Inspect

```bash
sudo nft list table inet noah_host
systemctl status noah-host-firewall
systemctl list-timers 'noah-host-firewall-rollback*'   # must be empty outside a change
```

### Change the operator prefix

Your address changed and SSH no longer answers? Use the provider's console, or a machine
inside the old prefix. Then, from a session that works, change the rule **with a rollback
armed first**:

```bash
sudo cp /etc/nftables.d/noah-host.nft /root/noah-host.nft.bak
sudo systemd-run --unit=noah-host-firewall-rollback --on-active=120 \
    /bin/sh -c 'cp /root/noah-host.nft.bak /etc/nftables.d/noah-host.nft; nft -f /etc/nftables.d/noah-host.nft'
sudo sed -i 's#ip saddr <old>/32 tcp dport#ip saddr <new>/32 tcp dport#' /etc/nftables.d/noah-host.nft
sudo nft -f /etc/nftables.d/noah-host.nft
# from the NEW address, open a NEW SSH session; if it gets in:
sudo systemctl stop noah-host-firewall-rollback.timer
```

An existing session proves nothing: established connections are always accepted.

### Two hypotheses to watch

The role rests on two facts not yet observed on a live cluster
(`docs/DESIGN.md`, open items Q3, Q8):

- **Pods reach the host through `cilium_host`, `cilium_net` or `lxc*`.** If a pod cannot
  reach the API server (`kubectl logs` showing timeouts to `10.43.0.1:443`) while the
  table is loaded, that assumption is wrong. To see the interface the dropped packets
  arrive on: `sudo nft insert rule inet noah_host input meta nftrace set 1`, then
  `sudo nft monitor trace` (reload the file afterwards to remove the trace rule).
- **The rollback timer survives the loss of the SSH session**, being owned by PID 1. Check
  it once by applying a wrong prefix on purpose: access must come back within three
  minutes.

### Cilium host policies

On every target, Cilium also filters what reaches the node (`hostFirewall`, decisions F1
to F13 in `docs/DESIGN.md`), **enforced** like the rest of the baseline.

| File | What it opens to the node |
|---|---|
| `gitops/network-policies/host.yaml` (`host-ingress`) | 22 and 6443 from `${OPERATOR_CIDR}`; API, kubelet, health and Hubble from the cluster; ICMP; DHCP replies; 80/443; the other nodes |
| `gitops/network-policies/stalwart/host-policy.yaml` (`host-ingress-mail`) | the mail ports, listed only while Stalwart is enabled |
| `gitops/network-policies/jitsi/host-policy.yaml` (`host-ingress-meet`) | UDP 10000 and TCP 5349, listed only while Jitsi is enabled |
| `gitops/network-policies/allow-host-to-pods.yaml` | the node to every pod (kubelet probes) |

`OPERATOR_CIDR` is in the `cluster-vars` ConfigMap, seeded by `cluster bootstrap
--operator-cidr`. To change it: `kubectl -n flux-system edit configmap cluster-vars`,
then `flux reconcile kustomization network-policies`; mirror the change in the nftables
table (see above), which must stay at least as open.

**State and drops.** `cluster status` and `cluster verify` show, per node, `Host
firewall: Enabled [<interface>]` and the flows dropped towards the node over the last
hour. By hand, inside an agent:

```bash
kubectl -n kube-system exec ds/cilium -c cilium-agent -- cilium-dbg status | grep 'Host firewall'
HOST_EP=$(kubectl -n kube-system exec ds/cilium -c cilium-agent -- \
  cilium-dbg endpoint get -l reserved:host -o 'jsonpath={$[0].id}')
kubectl -n kube-system exec ds/cilium -c cilium-agent -- \
  cilium-dbg monitor -t policy-verdict --related-to "$HOST_EP"
```

**First activation.** Observed once in audit on AWS (6 December 2026, `docs/DESIGN.md`
open items); still keep the provider console open on a new target and check, in this order: the host endpoint shows
`Disabled (Audit)` (QH1); SSH and the API still answer from a new session (QH9: the
cluster-wide `default-deny-all` must not select the host); the Garage nodes still reach
the Internet through the compute node (QH3); pods stay `Ready` (QH13, kubelet probes).

**Emergency: the node is unreachable.** From the provider console, on the node:

```bash
sudo crictl exec -it $(sudo crictl ps --name cilium-agent -q) \
  sh -c 'cilium-dbg endpoint config $(cilium-dbg endpoint get -l reserved:host -o "jsonpath={\$[0].id}") PolicyAuditMode=Enabled'
```

Then `flux suspend kustomization network-policies` and delete the faulty policy. This
is temporary: an agent restart enforces the policies again.

**Turning it off.** Two commits, in this order: remove the host policies and let Flux
prune them (the node is open again, no agent restart); then set `hostFirewall.enabled:
false`, which restarts the Cilium agents. In the other order the restart itself is the
outage.

---

## CrowdSec

Reads Traefik's access log, spots scans and probes, and has Traefik refuse the address for
one hour. Its WAF also compares each request with rules for known flaws. **On by default, in observation**: alerts, no ban. Ran on
OVHcloud on 1 January 2027, where the WAF reported real attacks; blocking is not fully checked
yet (`docs/DESIGN.md`, section W and open items).

A first installation needs nothing more. To add it to a **running cluster** that does not have
it (left out, or installed before it became the default):

```bash
python3 noah.py setup gitops --domain your-domain.com --with-crowdsec
python3 noah.py secrets apply        # BEFORE the push: without the Secret, every site answers 404
git add gitops/ && git commit -m 'feat: enable CrowdSec' && git push
python3 noah.py cluster verify       # fails if the plugin does not synchronise, or if the agent or the WAF has no rule
```

Traefik restarts: the sites are cut for a moment.

| To | Run |
|---|---|
| List alerts | `kubectl -n crowdsec exec deploy/crowdsec-lapi -- cscli alerts list` |
| List bans | same, `cscli decisions list` |
| Lift a ban (up to 60 s) | same, `cscli decisions delete --ip <ip>` |
| Ban by hand (up to 60 s, even in observation) | same, `cscli decisions add --ip <ip> --duration 1h` |

**Start blocking** after 24 to 48 h of normal use (photos, file sync, a call, webmail) without
a wrong alert: delete the `simulation.yaml` key from `config` in
`gitops/infrastructure/crowdsec/helmrelease.yaml`, then push. Delete it rather than set it to
`false`: the agent restarts only when the key disappears. A wrong alert goes into
`noah-whitelist.yaml`, in the same file.

**Let the WAF refuse requests**, as a separate step: its alerts are those of kind `waf` in the
list. Once normal use raises none, replace `noah/observe` with `noah/block` under
`appsec.acquisitions` in the same file, then push. Deleting `simulation.yaml` does not change
the WAF. `noah/block` answers 403 at once, and **bans for one hour after two different rules
within a minute, even while `simulation.yaml` is there**. To drop a rule that is wrong, add
`DISABLE_APPSEC_RULES` (its name) to `appsec.env`.

To check the WAF, open `/crowdsec-test-NtktlJHV4TfBSK3wvlhiOBnl` on any site from outside: an
`appsec-generic-test` alert appears (`noah/observe` only).

- The operator's prefix and the pods are never refused nor inspected: test from another connection.
- An office shares one public address: a ban there covers everyone.
- **CrowdSec down lets everything through**; the bans already known stay.
- Only the WAF sees attacks in query strings: the access log drops them on purpose. It skips
  Nextcloud's file transfers (`/remote.php/dav`), except names with spaces or accents, and any
  request it cannot judge within 0.5 s. Mail, SSH and
  video media are not covered.
- After `secrets rotate --service crowdsec --apply`, the old key stays registered: run `cscli
  bouncers delete traefik` as above, then `kubectl -n crowdsec rollout restart
  deploy/crowdsec-lapi` and `kubectl -n traefik rollout restart deploy/traefik`.

**Turn it off**, detection and WAF together: `setup gitops --domain your-domain.com
--without-crowdsec`, then commit and push. The choice is kept by later runs; the alert history
goes. Traefik restarts.

---

## Common operations

### Add an application

```bash
mkdir -p gitops/apps/myapp
# Add: namespace.yaml, helmrepository.yaml, helmrelease.yaml, kustomization.yaml
echo "  - myapp" >> gitops/apps/kustomization.yaml
git add -A && git commit -m "apps: add myapp" && git push
python3 noah.py flux sync     # optional
```

To publish it on the web, give its Ingress `ingressClassName: traefik`. The network
baseline blocks it until you allow two flows, on the pod port: Traefik to the app
(`gitops/network-policies/traefik.yaml`) and the app from Traefik, in a policy of its own
(model: `headlamp.yaml`, same folder; see [Editing the policies](#editing-the-policies)).

If the app needs a secret, add it to the canonical store and deliver it with
`secrets apply` — do not commit it.

### Pause / resume a HelmRelease

```yaml
# in gitops/apps/<svc>/helmrelease.yaml
spec:
  suspend: true
```

`git push`, do the manual work, then revert to `suspend: false`. This is the
recommended workflow for a major Cilium upgrade: suspend, run `cilium upgrade`
manually, then unsuspend.

### Force reconciliation

```bash
python3 noah.py flux sync                         # everything
flux reconcile helmrelease authentik -n authentik # one resource
```

### Watch what's happening

```bash
python3 noah.py flux status     # snapshot of every Flux resource
python3 noah.py flux logs -f    # live tail across controllers
python3 noah.py cluster status  # nodes + etcd + Flux roll-up
```

### Switch a live cluster from ingress-nginx to Traefik

Only for a cluster deployed before the switch; a new one starts with Traefik. The web
applications are down from the moment nginx stops until Flux has gone through `apps` and
`apps-extra`: allow ten minutes. Mail ports and calls in progress are not affected.

Two commits, **pushed one after the other**. The network policies are applied last, and
Traefik cannot start without its own: in one push, Flux would wait for it forever.

```bash
git log --oneline --grep='ingress'          # "prepare the switch", then "replace ingress-nginx"
git push origin <prepare>:main              # nginx still serves; its pod restarts once
flux get kustomizations                     # wait for network-policies at that revision
kubectl -n traefik get cnp                  # ingress-controller must be listed
kubectl get validatingwebhookconfigurations # no nginx entry left
git push origin <replace>:main
```

Then check that nothing is left of nginx, and that no DNS record moved:

```bash
kubectl get ns nginx-ingress; kubectl get ingressclass,clusterrole,clusterrolebinding | grep nginx
kubectl get ingress -A                      # class traefik, the node's public address
kubectl -n external-dns logs deploy/external-dns --since=15m | grep -i delete
```

To go back, revert the second commit only and push. nginx then lacks its own policy, for
the same reason: once Flux has created its namespace again, apply it by hand.

```bash
kubectl apply -f gitops/network-policies/nginx-ingress.yaml
```

### Tune the reconciliation cadence

The default `interval: 10m` suits most workloads. Drop it on a specific
Kustomization for faster rollouts, but don't go below 30 s (the controller
spends more time list-watching the API than reconciling):

```yaml
spec:
  interval: 1m
```

---

## SSO

Authentik is the identity provider. Every client is **provisioned automatically** during
reconciliation by `gitops/apps/authentik_provisioner.py`, run from one Job per service;
it is idempotent and there is no manual Authentik step. The bootstrap admin is
`akadmin`, email `akadmin@<domain>`.

| Service | Mechanism | Authentik provider | Notes |
|---|---|---|---|
| Headlamp | OIDC, confidential | `headlamp-oidc` | callback `/oidc-callback`; no cluster-admin binding by default, so a "Forbidden" view before sign-in is expected |
| Hubble UI | forward-auth (proxy provider) | `cilium-proxy` | defined in `gitops/apps/cilium-auth/`; Hubble's own ingress is disabled; everything is served `Cache-Control: no-cache`: the browser checks its copy before each use, so an expired session always comes back to the sign-in page |
| Nextcloud | OIDC, confidential (`user_oidc`) | `nextcloud-oidc` | local `admin` stays as break-glass |
| Stalwart | OIDC, **public** (PKCE) | `stalwart-oidc` | web interface callbacks `/admin/oauth/callback` and `/account/oauth/callback`; tokens also accepted over IMAP/SMTP (OAUTHBEARER) and JMAP |
| Jitsi | forward-auth (proxy provider) on `/auth/login` only | `jitsi-proxy` | `jitsi-auth` turns the session into a Jitsi token; guests do not sign in |

The Nextcloud provisioning Job also creates an Authentik group `admin` holding `akadmin`;
Nextcloud maps the `groups` claim, so its members are Nextcloud administrators. Stalwart
does not inherit roles from groups: its plan gives `akadmin` the administrator role
directly.

Verify:

```bash
AUTHENTIK_BOOTSTRAP_TOKEN=<token> python3 noah.py test headlamp --domain your-domain.com
AUTHENTIK_BOOTSTRAP_TOKEN=<token> python3 noah.py test cilium --domain your-domain.com
curl https://auth.your-domain.com/application/o/headlamp/.well-known/openid-configuration
```

The token is `bootstrap_token` of the `authentik` service in the canonical store
(`secrets canonical --show`). `noah test sso` expects to run on the node: it needs
`helm` and in-cluster Redis access.

---

## Scaling to HA

A single-node cluster runs embedded etcd as a single member. To grow to a
3-node quorum:

```bash
python3 noah.py cluster add-nodes --primary <existing-node-ip> --nodes node2,node3 \
  --ssh-user ubuntu --ssh-key ~/.ssh/id_ed25519
```

New servers join the etcd cluster; quorum then tolerates one node failure.
Keep inter-node latency below 10 ms.

---

## DNS day-2

external-dns reconciles A records from Ingress resources. To rotate the
Cloudflare token, update it in the canonical store and re-deliver:

```bash
python3 noah.py secrets rotate --service cloudflare --apply
kubectl rollout restart deploy -n external-dns
```

The policy and owner ID are set in
`gitops/infrastructure/external-dns/helmrelease.yaml` (`policy: sync`,
`txtOwnerId: noah`) — edit and push to change either. There is no environment
variable for them.

> [!WARNING]
> `sync` deletes the records external-dns owns when their Ingress or
> DNSEndpoint goes away, and the owner ID is the same constant in every NOAH
> deployment. Two clusters sharing one Cloudflare zone will fight over the same
> records. Use one zone per deployment unless you change `txtOwnerId` first.

Subdomains are literals in the Ingress manifests (`auth.`, `headlamp.`,
`cilium.` — only `${DOMAIN}` is substituted by Flux). To change one, edit the
manifest and push:

```bash
# e.g. gitops/apps/authentik/authentik-ingress.yaml → host: "sso.${DOMAIN}"
git add gitops/ && git commit -m "apps: move authentik to sso." && git push
```

> `config override` and the `NOAH_*_SUBDOMAIN` variables only affect the
> `config` command group's output (process-local); they do **not** change what
> Flux deploys.

---

## Disaster recovery

| Scenario | Recovery |
|---|---|
| Single-node cluster gone | Re-run `noah cluster bootstrap`; Flux reconstructs all state. |
| One HA node down | Quorum holds; replace the node and run `noah cluster add-nodes`. |
| `Age/keys.txt` lost, backup intact | Restore the backup as `Age/keys.txt`, then re-run bootstrap. |
| Canonical store **or** Age key lost | Generated secrets are unrecoverable. Restore the offline backup of `Secrets/canonical-secrets.enc.yaml` **and** `Age/keys.txt`. |
| GitOps repo gone | Restore from any clone — Flux re-reconciles. Secrets are unaffected (not in Git); re-run `secrets apply` if needed. |
| Garage machines gone | Rebuild them (`garage infra apply`), then `garage deploy && garage provision`. The **same** S3 credentials are re-imported from the canonical store, so nothing in the cluster has to change, except the address and certificate used by [Backups](#backups): run `secrets apply`. |
| `Age/garage-admin.txt` lost | Every Garage administration secret is unrecoverable, and `Age/keys.txt` **cannot** decrypt them — that separation is the feature. Restore the offline escrow copy. |

**Back up regularly — but not into one archive.** The cluster domain and the
Garage administration domain must not travel together: a single medium holding
both identities recreates in the storage cupboard exactly the separation the
code maintains.

```bash
# Cluster domain
python3 noah.py setup export-keys cluster noah-cluster-$(date +%Y%m%d).age

# Garage administration domain, with the OpenTofu state: separate medium, separate custody
python3 noah.py setup export-keys storage noah-storage-$(date +%Y%m%d).age
```

Each file is encrypted with the passphrase you type. To restore one, from the root of a
clone: `age -d <file> | tar -x`.

---

## Dashboard

`python3 noah.py web` opens a page on this machine only. Once a platform is installed, it
shows whether each application answered at the last check (it does not check by itself),
the backups last listed and whether the keys were copied elsewhere. It
starts the read-only commands (`cluster verify`, `cluster status`, `setup doctor`,
`backup list`) and keeps their logs in `.noah/jobs/`, with the known secrets hidden.

**Sign-in details** lists the address, user and password of each installed application. A
password is sent to the page only when you ask for it. It is the one NOAH generated: one
changed inside an application is not known here.

It also **restores** an application from a listed backup and **removes** the platform. Both
ask you to type the domain. A restore cannot be stopped half-way from the page.

**Settings → Activity log** draws every step carried out from this machine, in the page or in
a terminal, with its time, duration and result. The source is `.noah/history.jsonl`. It does
not know what Flux does on its own, nor what was done from another machine.

Commands that change something run **one at a time**, in the terminal and in the page: the
second one is refused and names the first (`.noah/lock`).

---

## Command reference

| Group | Command | Purpose |
|---|---|---|
| *(top-level)* | `web` / `install` / `uninstall` | [Guided installation](DEPLOYMENT_GUIDE.md#guided-installation), dashboard, [removal](DEPLOYMENT_GUIDE.md#tearing-down) |
| `setup` | `initialize` / `gitops` / `publish` / `export-keys` / `doctor` / `reset` / `update-sops` | Environment, gitops, copies of the keys |
| `cluster` | `bootstrap` / `add-nodes` / `status` / `verify` / `clean-dns` / `destroy` | Cluster lifecycle |
| `flux` | `sync` / `status` / `logs` | Drive the FluxCD controllers |
| `garage` | `deploy` / `provision` / `status` / `nat` / `admin *` / `infra *` | Object storage outside the cluster |
| `backup` | `run` / `list` / `restore` | Databases, files and mail, to Garage |
| `secrets` | `apply` / `rotate` / `canonical` / `generate` / `regenerate` / `validate` / `init` | Manage the canonical store |
| `password` | `show-password` / `new` | Authentik admin credentials |
| `certificates` | `deploy-manager` / `generate-certs` / `list` | TLS certificate helpers |
| `test` | `sso` / `headlamp` / `cilium` | Post-deploy service checks |
| `config` | `domains` / `show` / `override` / `helm-values` | Inspect dynamic-domain config |
| *(top-level)* | `status` | Status of all deployed services |

Run `python3 noah.py <group> --help` for the full option list of any command.
