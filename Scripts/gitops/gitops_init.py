# SPDX-License-Identifier: AGPL-3.0-or-later
#
# NOAH - Network Operations & Automation Hub
# Copyright (C) 2026 Nicolas Engel <contact@nicolasengel.fr>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""
Automates preparation of the NOAH GitOps repository (gitops/ subdirectory):
  1. Substitute the ${NODE_PUBLIC_IP} placeholder in plain manifests (the
     ${DOMAIN} placeholder is left for Flux to substitute at apply time via
     Kustomization postBuild.substituteFrom — the cluster-vars ConfigMap)
  2. Load secrets from the canonical store (generating missing ones automatically)
  3. Decrypt any already-encrypted *.enc.yaml files (idempotent re-runs)
  4. Fill *.enc.yaml placeholders
  5. Write .sops.yaml from the local Age public key
  6. SOPS-encrypt every *.enc.yaml in-place

The gitops/ directory is part of the NOAH mono-repo.  After running this
command, commit and push the NOAH repo to GitHub so Flux can reconcile:
    git add gitops/ && git commit -m 'chore: update GitOps configuration'
    git push origin main
"""
from __future__ import annotations

import base64
import os
import subprocess
from pathlib import Path

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _run(cmd: list[str], cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, cwd=cwd, check=check)


def _age_public_key(project_root: Path) -> str:
    key_file = project_root / "Age" / "keys.txt"
    if not key_file.exists():
        raise RuntimeError(
            "Age key not found. Run 'python3 noah.py setup initialize' first."
        )
    for line in key_file.read_text().splitlines():
        if line.startswith("# public key:"):
            return line.split(":", 1)[1].strip()
        if line.startswith("age1"):
            return line.strip()
    raise RuntimeError("Could not parse Age public key from Age/keys.txt.")


def _write_sops_yaml(target_dir: Path, age_public_key: str) -> None:
    content = f"""\
creation_rules:
  - path_regex: \\.enc\\.yaml$
    age: {age_public_key}
"""
    (target_dir / ".sops.yaml").write_text(content)


def _infer_previous_domain(gitops_dir: Path, current_domain: str) -> str | None:
    """Scan plain .yaml files for an `admin@<domain>` pattern to recover the
    previously-used domain when the canonical store doesn't have one yet —
    handles the migration case where existing files were filled with some
    domain before this rotation feature existed. Returns a value only when
    exactly one candidate domain (other than example.com or the current
    --domain) appears across the tree, to avoid guessing under ambiguity."""
    import re
    pattern = re.compile(r"admin@([A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,})")
    candidates: set[str] = set()
    for yaml_file in gitops_dir.rglob("*.yaml"):
        if yaml_file.name.endswith(".enc.yaml"):
            continue
        for m in pattern.finditer(yaml_file.read_text()):
            d = m.group(1)
            if d not in ("example.com", current_domain):
                candidates.add(d)
    return next(iter(candidates)) if len(candidates) == 1 else None


def app_enabled(gitops_dir: Path, app: str) -> bool:
    """Whether apps-extra/kustomization.yaml currently lists the optional `app`."""
    kustomization = gitops_dir / "apps-extra" / "kustomization.yaml"
    return kustomization.exists() and f"  - {app}" in kustomization.read_text().splitlines()


def crowdsec_enabled(gitops_dir: Path) -> bool:
    """Whether infrastructure/kustomization.yaml lists CrowdSec (detection and WAF)."""
    kustomization = gitops_dir / "infrastructure" / "kustomization.yaml"
    return kustomization.exists() and "  - crowdsec" in kustomization.read_text().splitlines()


# Every kustomization.yaml that lists an optional app, toggled together.
# apps-extra carries the app and its pod policies (network-policies for
# Nextcloud); network-policies carries its HOST policy (ports on the node), which must land in the same stage as the
# other host policy, never before it (DESIGN.md F10).
_TOGGLED_KUSTOMIZATIONS = ("apps-extra", "network-policies")

#: Applications each profile lists (DESIGN.md D20). The network and identity
#: layer (gitops/infrastructure/, gitops/apps/) is always deployed.
PROFILES = {"minimal": (), "full": ("nextcloud", "stalwart", "jitsi")}
#: Optional applications whose data goes with their namespace (Jitsi has none).
_STATEFUL_APPS = ("nextcloud", "stalwart")


def _set_app_enabled(gitops_dir: Path, app: str, enabled: bool, print_status,
                     kustomizations: tuple[str, ...] = _TOGGLED_KUSTOMIZATIONS) -> None:
    """Add or remove the entry of an optional app (nextcloud, stalwart, jitsi) in every
    kustomization that lists it.

    Only the Kustomization entries are toggled: the manifests under
    apps-extra/<app>/ and network-policies/<app>/ and the rendered Secrets are
    unaffected, so enabling it later needs no other change.
    """
    entry = f"  - {app}"
    files = [gitops_dir / name / "kustomization.yaml" for name in kustomizations]
    missing = [str(f) for f in files if not f.exists()]
    if missing:
        raise RuntimeError(
            f"{', '.join(missing)} not found — cannot toggle the {app.capitalize()} entry. "
            "The gitops/ tree looks incomplete."
        )

    for kustomization in files:
        lines = kustomization.read_text().splitlines()
        if enabled == (entry in lines):
            continue
        if enabled:
            lines.append(entry)
        else:
            lines.remove(entry)
        kustomization.write_text("\n".join(lines) + "\n")
        print_status(
            f"[SUCCESS] {app.capitalize()} {'added to' if enabled else 'removed from'} "
            f"{kustomization.parent.name}/kustomization.yaml",
            "SUCCESS",
        )


def _set_backups(gitops_dir: Path, enabled: bool, print_status) -> None:
    """List the backup of each deployed application, or none: the namespace of
    an application left out would not exist."""
    from Scripts.security.security_manager import BACKUP_APPS

    for app in BACKUP_APPS:
        _set_app_enabled(gitops_dir, f"backup/{app}",
                         enabled and (app == "authentik" or app_enabled(gitops_dir, app)),
                         print_status, kustomizations=("apps-extra",))


def _indent_pem(pem: str, indent: str = "    ") -> str:
    """Re-indent a PEM block so it can replace a placeholder sitting inside a
    YAML block scalar (`|`). The first line inherits the placeholder's own
    indentation; subsequent lines get `indent` prepended."""
    return ("\n" + indent).join(pem.strip().splitlines())


def _dkim_txt_value(private_key_pem: str) -> str:
    """Derive the DKIM TXT record value (v=DKIM1; k=rsa; p=<b64 SPKI>) from
    the stored private key, so the published record always matches the key
    Stalwart signs with."""
    if not private_key_pem:
        return ""
    result = subprocess.run(
        ["openssl", "pkey", "-pubout", "-outform", "DER"],
        input=private_key_pem.encode(), capture_output=True
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"Failed to derive DKIM public key:\n{result.stderr.decode()}"
        )
    return f"v=DKIM1; k=rsa; p={base64.b64encode(result.stdout).decode()}"


def _get_or_generate_secrets(
    project_root: Path, domain: str, previous_domain: str | None = None
) -> dict:
    """Return all secrets needed to fill the enc.yaml placeholders."""
    from Scripts.security.canonical_store import get_canonical_store
    from Scripts.security.security_manager import NoahSecurityManager

    store = get_canonical_store(project_root)
    manager = NoahSecurityManager(project_root=project_root)

    for service in ("authentik", "headlamp", "cloudflare", "nextcloud", "stalwart", "jitsi",
                    "crowdsec", "backup"):
        manager.generate_service_secrets(service)

    # Garage S3 consumption keys. Generated by _service_generators() in the
    # Garage shape (§6.2) and IMPOSED on Garage afterwards by
    # `noah garage provision`, never the other way round.
    from Scripts.security.security_manager import BACKUP_APPS, GARAGE_S3_SERVICES
    for service in GARAGE_S3_SERVICES:
        manager.generate_service_secrets(service)

    cf = store.get_service_secrets("cloudflare")
    auth = store.get_service_secrets("authentik")
    headlamp = store.get_service_secrets("headlamp")
    nextcloud = store.get_service_secrets("nextcloud")
    stalwart = store.get_service_secrets("stalwart")
    jitsi = store.get_service_secrets("jitsi")
    crowdsec = store.get_service_secrets("crowdsec")

    backup = store.get_service_secrets("backup")
    garage = store.get_garage_endpoint()
    garage_nodes = garage.get("nodes", [])

    cf_token = cf.get("api_token")
    if not cf_token:
        raise RuntimeError(
            "Cloudflare API token not found in canonical store.\n"
            "Run: python3 Scripts/security/set_cloudflare_token.py 'your-token'"
        )

    def _ys(v: str) -> str:
        """Return a YAML-safe single-quoted scalar for embedding in a YAML block."""
        return "'" + v.replace("'", "''") + "'"

    replacements: dict[str, str] = {}

    # Domain rotation: if a previous run wrote a different domain, swap it for
    # the new one before the standard `example.com` rule (which has nothing
    # left to match once a file has already been filled with a real domain).
    # Email form first so a `<prev> → <new>` pass doesn't have to know about it.
    if previous_domain and previous_domain != domain:
        replacements[f"admin@{previous_domain}"] = f"admin@{domain}"
        replacements[previous_domain] = domain

    replacements.update({
        # Plain values — used in Kubernetes Secret stringData fields (not nested YAML)
        "REPLACE_WITH_CLOUDFLARE_TOKEN":       cf_token,
        "REPLACE_WITH_OIDC_CLIENT_ID":         headlamp.get("oidc_client_id", "headlamp"),
        "REPLACE_WITH_OIDC_CLIENT_SECRET":     headlamp.get("oidc_client_secret", ""),
        "REPLACE_WITH_NEXTCLOUD_ADMIN_PASSWORD":     nextcloud.get("admin_password", ""),
        "REPLACE_WITH_NEXTCLOUD_DB_PASSWORD":        nextcloud.get("db_password", ""),
        "REPLACE_WITH_NEXTCLOUD_DB_ROOT_PASSWORD":   nextcloud.get("db_root_password", ""),
        "REPLACE_WITH_NEXTCLOUD_REDIS_PASSWORD":     nextcloud.get("redis_password", ""),
        "REPLACE_WITH_NEXTCLOUD_OIDC_CLIENT_ID":     nextcloud.get("oidc_client_id", "nextcloud"),
        "REPLACE_WITH_NEXTCLOUD_OIDC_CLIENT_SECRET": nextcloud.get("oidc_client_secret", ""),
        "REPLACE_WITH_STALWART_ADMIN_PASSWORD":      stalwart.get("admin_password", ""),
        "REPLACE_WITH_STALWART_OIDC_CLIENT_ID":      stalwart.get("oidc_client_id", "stalwart"),
        "REPLACE_WITH_STALWART_OIDC_CLIENT_SECRET":  stalwart.get("oidc_client_secret", ""),
        "REPLACE_WITH_STALWART_DKIM_KEY_PEM":  _indent_pem(stalwart.get("dkim_private_key", "")),
        "REPLACE_WITH_STALWART_DKIM_TXT":      _dkim_txt_value(stalwart.get("dkim_private_key", "")),
        "REPLACE_WITH_JITSI_JWT_APP_SECRET":         jitsi.get("jwt_app_secret", ""),
        "REPLACE_WITH_JITSI_JICOFO_AUTH_PASSWORD":   jitsi.get("jicofo_auth_password", ""),
        "REPLACE_WITH_JITSI_JVB_AUTH_PASSWORD":      jitsi.get("jvb_auth_password", ""),
        "REPLACE_WITH_JITSI_TURN_SECRET":            jitsi.get("turn_secret", ""),
        "REPLACE_WITH_CROWDSEC_BOUNCER_KEY":         crowdsec.get("bouncer_key", ""),
        "REPLACE_WITH_BOOTSTRAP_TOKEN":        auth.get("bootstrap_token", ""),
        "admin@example.com":                   f"admin@{domain}",
        # YAML-quoted values — embedded inside a `values.yaml: |` block (nested YAML)
        "REPLACE_WITH_50_CHAR_SECRET":         _ys(auth.get("secret_key", "")),
        "REPLACE_WITH_ADMIN_PASSWORD":         _ys(auth.get("bootstrap_password", "")),
        "REPLACE_WITH_POSTGRES_PASSWORD":      _ys(auth.get("postgresql_password", "")),
        "REPLACE_WITH_POSTGRES_ROOT_PASSWORD": _ys(auth.get("postgresql_password", "")),
    })

    replacements["REPLACE_WITH_GARAGE_NODES"] = _ys(" ".join(garage_nodes))
    replacements["REPLACE_WITH_GARAGE_CA_PEM"] = _indent_pem(garage.get("ca_pem", ""))
    replacements["REPLACE_WITH_GARAGE_NODE_CIDRS"] = (
        "[" + ", ".join(f"{node}/32" for node in garage_nodes) + "]")
    for app in BACKUP_APPS:
        replacements[f"REPLACE_WITH_BACKUP_{app.upper()}_PASSWORD"] = backup.get(f"{app}_password", "")

    # One pair of placeholders per Garage consumer. garage-gitmirror is absent
    # ON PURPOSE — it has no consuming namespace and no manifest (§7).
    for service in GARAGE_S3_SERVICES:
        creds = store.get_service_secrets(service)
        suffix = service.removeprefix("garage-").upper()
        replacements[f"REPLACE_WITH_GARAGE_{suffix}_KEY_ID"] = creds.get("access_key_id", "")
        replacements[f"REPLACE_WITH_GARAGE_{suffix}_SECRET"] = creds.get("secret_access_key", "")

    return replacements


def _fill_file(path: Path, replacements: dict) -> None:
    text = path.read_text()
    for placeholder, value in replacements.items():
        text = text.replace(placeholder, value)
    path.write_text(text)


def _is_sops_encrypted(path: Path) -> bool:
    text = path.read_text()
    return text.startswith("sops:") or "\nsops:" in text


# Plaintext templates for every *.enc.yaml file the gitops/ tree owns. Used to
# regenerate a file when SOPS cannot decrypt it because the recipient on the
# envelope no longer matches any locally available age identity (e.g. the
# Age/keys.txt was rotated and the old private key is gone). Keyed by the
# file's path relative to gitops/. Placeholder strings here MUST match keys
# produced by _get_or_generate_secrets so step 4 can substitute real values.
_DEFAULT_TEMPLATES: dict[str, str] = {
    "infrastructure/external-dns/cloudflare-secret.enc.yaml": """\
apiVersion: v1
kind: Secret
metadata:
  name: cloudflare-api-token
  namespace: external-dns
type: Opaque
stringData:
  api-token: REPLACE_WITH_CLOUDFLARE_TOKEN
""",
    "infrastructure/cert-manager-issuers/cloudflare-secret.enc.yaml": """\
apiVersion: v1
kind: Secret
metadata:
  name: cloudflare-api-token
  namespace: cert-manager
type: Opaque
stringData:
  api-token: REPLACE_WITH_CLOUDFLARE_TOKEN
""",
    "apps/authentik/bootstrap-token.enc.yaml": """\
apiVersion: v1
kind: Secret
metadata:
  name: authentik-bootstrap-token
  namespace: authentik
type: Opaque
stringData:
  # Key name matches the AUTHENTIK_TOKEN env var the inline provisioner
  # script (authentik-provisioner-script ConfigMap) reads via `envFrom`.
  AUTHENTIK_TOKEN: REPLACE_WITH_BOOTSTRAP_TOKEN
""",
    "apps/authentik/values-secret.enc.yaml": """\
apiVersion: v1
kind: Secret
metadata:
  name: authentik-values
  namespace: authentik
type: Opaque
stringData:
  values.yaml: |
    authentik:
      secret_key: REPLACE_WITH_50_CHAR_SECRET
      bootstrap_password: REPLACE_WITH_ADMIN_PASSWORD
      bootstrap_token: REPLACE_WITH_BOOTSTRAP_TOKEN
      # akadmin@, not admin@: Stalwart uses the Authentik email as the mailbox
      # address, and NOAH creates an Authentik group named `admin`, which
      # Stalwart materializes as the group principal admin@<domain>. The
      # generic "admin@example.com" rule still rewrites the domain part.
      bootstrap_email: akadmin@example.com
      postgresql:
        password: REPLACE_WITH_POSTGRES_PASSWORD
    postgresql:
      auth:
        password: REPLACE_WITH_POSTGRES_PASSWORD
        postgresPassword: REPLACE_WITH_POSTGRES_ROOT_PASSWORD
""",
    "apps/headlamp/oidc-secret.enc.yaml": """\
apiVersion: v1
kind: Secret
metadata:
  name: headlamp-oidc
  namespace: headlamp
type: Opaque
stringData:
  # Env-format keys: the Headlamp chart consumes this Secret via envFrom
  # (config.oidc.externalSecret), so the keys become container env vars
  # referenced as $(OIDC_CLIENT_ID)/$(OIDC_CLIENT_SECRET) in the args.
  OIDC_CLIENT_ID: REPLACE_WITH_OIDC_CLIENT_ID
  OIDC_CLIENT_SECRET: REPLACE_WITH_OIDC_CLIENT_SECRET
""",
    "apps/headlamp/oidc-provision-secret.enc.yaml": """\
apiVersion: v1
kind: Secret
metadata:
  name: headlamp-oidc-provision
  namespace: authentik
type: Opaque
stringData:
  # Consumed via envFrom by the authentik-provision-headlamp Job (which runs in
  # the authentik namespace). Same client id/secret as the headlamp-oidc Secret
  # in the headlamp namespace, so the OIDC client registered in Authentik
  # matches the credentials Headlamp authenticates with.
  OIDC_CLIENT_ID: REPLACE_WITH_OIDC_CLIENT_ID
  OIDC_CLIENT_SECRET: REPLACE_WITH_OIDC_CLIENT_SECRET
""",
    # --- Garage S3 credentials (Garage.md §7) -----------------------------
    #
    # Four Secrets, one per CONSUMING namespace. There is deliberately none for
    # `garage-gitmirror`: the mirror is produced by the backup tooling from the
    # operator workstation, not by a pod (§7), so its key stays in the store
    # and no manifest is rendered for it.
    #
    # These credentials ARE readable from the compute node, by design — being
    # read by the cluster is their purpose. Their compromise is an accepted
    # risk, covered by the ZFS snapshots of §10 of the state map, precisely
    # because Garage cannot grant write without granting delete.
    "apps-extra/nextcloud/garage-s3-secret.enc.yaml": """\
apiVersion: v1
kind: Secret
metadata:
  name: garage-nextcloud-s3
  namespace: nextcloud
type: Opaque
stringData:
  # Env-format keys: the Nextcloud chart consumes primary object storage
  # through OBJECTSTORE_S3_* environment variables.
  OBJECTSTORE_S3_BUCKET: nextcloud-objects
  OBJECTSTORE_S3_HOST: s3.${DOMAIN}
  OBJECTSTORE_S3_PORT: "443"
  OBJECTSTORE_S3_SSL: "true"
  OBJECTSTORE_S3_REGION: garage
  # Garage addresses buckets by path, not by virtual host: the wildcard DNS a
  # virtual-hosted style would need does not exist on this segment.
  OBJECTSTORE_S3_USEPATH_STYLE: "true"
  OBJECTSTORE_S3_KEY: REPLACE_WITH_GARAGE_NEXTCLOUD_KEY_ID
  OBJECTSTORE_S3_SECRET: REPLACE_WITH_GARAGE_NEXTCLOUD_SECRET
""",
    "apps-extra/cnpg/garage-s3-secret.enc.yaml": """\
apiVersion: v1
kind: Secret
metadata:
  name: garage-pgwal-s3
  namespace: cnpg-system
type: Opaque
stringData:
  # Key names follow the CloudNativePG barmanObjectStore convention; the
  # Cluster resource that consumes them arrives with lot 4.
  ACCESS_KEY_ID: REPLACE_WITH_GARAGE_PGWAL_KEY_ID
  ACCESS_SECRET_KEY: REPLACE_WITH_GARAGE_PGWAL_SECRET
  ENDPOINT_URL: https://s3.${DOMAIN}
  BUCKET_NAME: pg-wal
  REGION: garage
""",
    "apps-extra/observability/garage-s3-secret.enc.yaml": """\
apiVersion: v1
kind: Secret
metadata:
  name: garage-logs-s3
  namespace: observability
type: Opaque
stringData:
  # Generic S3 environment variables: the log store that consumes them
  # (VictoriaLogs or Loki) arrives with lot 13.
  AWS_ACCESS_KEY_ID: REPLACE_WITH_GARAGE_LOGS_KEY_ID
  AWS_SECRET_ACCESS_KEY: REPLACE_WITH_GARAGE_LOGS_SECRET
  AWS_ENDPOINT_URL: https://s3.${DOMAIN}
  BUCKET_NAME: logs
  AWS_REGION: garage
""",
    "apps-extra/nextcloud/app-secret.enc.yaml": """\
apiVersion: v1
kind: Secret
metadata:
  name: nextcloud-app
  namespace: nextcloud
type: Opaque
stringData:
  # Consumed by the Nextcloud chart: admin credentials via
  # nextcloud.existingSecret, DB credentials via externalDatabase.existingSecret
  # + the bundled PostgreSQL subchart (global.postgresql.auth.existingSecret),
  # Redis password via redis.auth.existingSecret.
  admin-username: admin
  admin-password: REPLACE_WITH_NEXTCLOUD_ADMIN_PASSWORD
  db-username: nextcloud
  db-password: REPLACE_WITH_NEXTCLOUD_DB_PASSWORD
  db-root-password: REPLACE_WITH_NEXTCLOUD_DB_ROOT_PASSWORD
  redis-password: REPLACE_WITH_NEXTCLOUD_REDIS_PASSWORD
""",
    "apps-extra/nextcloud/oidc-secret.enc.yaml": """\
apiVersion: v1
kind: Secret
metadata:
  name: nextcloud-oidc
  namespace: nextcloud
type: Opaque
stringData:
  # Exposed to the Nextcloud container via nextcloud.extraEnv so the
  # post-installation hook can register the user_oidc provider.
  OIDC_CLIENT_ID: REPLACE_WITH_NEXTCLOUD_OIDC_CLIENT_ID
  OIDC_CLIENT_SECRET: REPLACE_WITH_NEXTCLOUD_OIDC_CLIENT_SECRET
""",
    "apps-extra/nextcloud/oidc-provision-secret.enc.yaml": """\
apiVersion: v1
kind: Secret
metadata:
  name: nextcloud-oidc-provision
  namespace: authentik
type: Opaque
stringData:
  # Consumed via envFrom by the authentik-provision-nextcloud Job. Same
  # client id/secret as the nextcloud-oidc Secret in the nextcloud namespace.
  OIDC_CLIENT_ID: REPLACE_WITH_NEXTCLOUD_OIDC_CLIENT_ID
  OIDC_CLIENT_SECRET: REPLACE_WITH_NEXTCLOUD_OIDC_CLIENT_SECRET
""",
    "apps-extra/stalwart/app-secret.enc.yaml": """\
apiVersion: v1
kind: Secret
metadata:
  name: stalwart-app
  namespace: stalwart
type: Opaque
stringData:
  # Stalwart v0.16 consumes these out of band (no config.toml): ADMIN_SECRET is
  # the break-glass admin, pinned via STALWART_RECOVERY_ADMIN on the StatefulSet
  # and used by the stalwart-config Job to authenticate; DKIM_PRIVATE_KEY is
  # injected into the datastore by that Job's `stalwart-cli apply` plan.
  ADMIN_SECRET: REPLACE_WITH_STALWART_ADMIN_PASSWORD
  DKIM_PRIVATE_KEY: |
    REPLACE_WITH_STALWART_DKIM_KEY_PEM
""",
    "apps-extra/stalwart/oidc-provision-secret.enc.yaml": """\
apiVersion: v1
kind: Secret
metadata:
  name: stalwart-oidc-provision
  namespace: authentik
type: Opaque
stringData:
  # Consumed via envFrom by the authentik-provision-stalwart Job.
  OIDC_CLIENT_ID: REPLACE_WITH_STALWART_OIDC_CLIENT_ID
  OIDC_CLIENT_SECRET: REPLACE_WITH_STALWART_OIDC_CLIENT_SECRET
""",
    "apps-extra/stalwart/dns-vars-secret.enc.yaml": """\
apiVersion: v1
kind: Secret
metadata:
  name: stalwart-dns-vars
  namespace: flux-system
type: Opaque
stringData:
  # Not secret material (a DKIM *public* key), but delivered through the same
  # out-of-band channel because its value is derived per-deployment from the
  # canonical store. The apps-extra Flux Kustomization substitutes
  # ${DKIM_TXT_VALUE} into the Stalwart DNSEndpoint records from this Secret
  # (postBuild.substituteFrom).
  DKIM_TXT_VALUE: REPLACE_WITH_STALWART_DKIM_TXT
""",
    "apps-extra/jitsi/app-secret.enc.yaml": """\
apiVersion: v1
kind: Secret
metadata:
  name: jitsi-app
  namespace: jitsi
type: Opaque
stringData:
  # JWT_APP_SECRET is shared by jitsi-auth, which signs tokens, and Prosody,
  # which checks them: whoever holds it can sign in to any meeting as anyone.
  JWT_APP_SECRET: REPLACE_WITH_JITSI_JWT_APP_SECRET
  JICOFO_AUTH_PASSWORD: REPLACE_WITH_JITSI_JICOFO_AUTH_PASSWORD
  JVB_AUTH_PASSWORD: REPLACE_WITH_JITSI_JVB_AUTH_PASSWORD
  # Shared by Prosody, which derives participants' relay credentials, and coturn.
  TURN_SECRET: REPLACE_WITH_JITSI_TURN_SECRET
""",
    # The same key in two namespaces: the local API registers it, and the plugin of
    # Traefik reads a Secret only next to its Middleware. Delivered even while
    # CrowdSec is off: enabled without it, every site answers 404 (DESIGN.md W).
    "infrastructure/crowdsec/bouncer-secret.enc.yaml": """\
apiVersion: v1
kind: Secret
metadata:
  name: crowdsec-bouncer
  namespace: crowdsec
type: Opaque
stringData:
  api-key: REPLACE_WITH_CROWDSEC_BOUNCER_KEY
---
apiVersion: v1
kind: Secret
metadata:
  name: crowdsec-bouncer
  namespace: traefik
type: Opaque
stringData:
  api-key: REPLACE_WITH_CROWDSEC_BOUNCER_KEY
""",
    "apps-extra/backup/authentik/repository-secret.enc.yaml": """\
apiVersion: v1
kind: Secret
metadata:
  name: backup-repository
  namespace: authentik
type: Opaque
stringData:
  S3_NODES: REPLACE_WITH_GARAGE_NODES
  AWS_ACCESS_KEY_ID: REPLACE_WITH_GARAGE_BACKUP_KEY_ID
  AWS_SECRET_ACCESS_KEY: REPLACE_WITH_GARAGE_BACKUP_SECRET
  # Without it the backups cannot be read, by anyone.
  RESTIC_PASSWORD: REPLACE_WITH_BACKUP_AUTHENTIK_PASSWORD
  ca.crt: |
    REPLACE_WITH_GARAGE_CA_PEM
""",
    "apps-extra/backup/nextcloud/repository-secret.enc.yaml": """\
apiVersion: v1
kind: Secret
metadata:
  name: backup-repository
  namespace: nextcloud
type: Opaque
stringData:
  S3_NODES: REPLACE_WITH_GARAGE_NODES
  AWS_ACCESS_KEY_ID: REPLACE_WITH_GARAGE_BACKUP_KEY_ID
  AWS_SECRET_ACCESS_KEY: REPLACE_WITH_GARAGE_BACKUP_SECRET
  # Without it the backups cannot be read, by anyone.
  RESTIC_PASSWORD: REPLACE_WITH_BACKUP_NEXTCLOUD_PASSWORD
  ca.crt: |
    REPLACE_WITH_GARAGE_CA_PEM
""",
    "apps-extra/backup/stalwart/repository-secret.enc.yaml": """\
apiVersion: v1
kind: Secret
metadata:
  name: backup-repository
  namespace: stalwart
type: Opaque
stringData:
  S3_NODES: REPLACE_WITH_GARAGE_NODES
  AWS_ACCESS_KEY_ID: REPLACE_WITH_GARAGE_BACKUP_KEY_ID
  AWS_SECRET_ACCESS_KEY: REPLACE_WITH_GARAGE_BACKUP_SECRET
  # Without it the backups cannot be read, by anyone.
  RESTIC_PASSWORD: REPLACE_WITH_BACKUP_STALWART_PASSWORD
  ca.crt: |
    REPLACE_WITH_GARAGE_CA_PEM
""",
    "apps-extra/backup/vars-secret.enc.yaml": """\
apiVersion: v1
kind: Secret
metadata:
  name: backup-vars
  namespace: flux-system
type: Opaque
stringData:
  # Not secret: a YAML list, substituted by Flux into the backup network policy.
  GARAGE_NODE_CIDRS: "REPLACE_WITH_GARAGE_NODE_CIDRS"
""",
}


def _is_unreachable_recipient_error(stderr: str) -> bool:
    return "no identity matched any of the recipients" in stderr


def _decrypt_or_regenerate(
    enc_file: Path,
    gitops_dir: Path,
    age_key_file: Path,
    print_status,
) -> bool:
    """Decrypt enc_file in place. If decryption fails because the file is
    sealed to an age recipient we no longer have the private key for,
    overwrite it with the plaintext template (so step 4 can re-substitute
    placeholders and step 6 can re-encrypt under the current key).

    Returns True if the file was regenerated from a template (meaning the
    original ciphertext is unrecoverable and must be re-encrypted fresh);
    False if it was decrypted normally (meaning the original ciphertext
    can be reused if the plaintext doesn't end up changing)."""
    env = {**os.environ, "SOPS_AGE_KEY_FILE": str(age_key_file)}
    result = subprocess.run(
        ["sops", "--decrypt", "--in-place", str(enc_file)],
        env=env, capture_output=True, text=True
    )
    if result.returncode == 0:
        return False

    if not _is_unreachable_recipient_error(result.stderr):
        raise RuntimeError(f"SOPS decryption failed for {enc_file}:\n{result.stderr}")

    rel = str(enc_file.relative_to(gitops_dir))
    template = _DEFAULT_TEMPLATES.get(rel)
    if template is None:
        raise RuntimeError(
            f"SOPS decryption failed for {enc_file} because the file is sealed "
            f"to an age recipient not present in {age_key_file}, and no "
            f"regeneration template is registered for '{rel}'. Either restore "
            f"the original age private key, or add an entry for this path to "
            f"_DEFAULT_TEMPLATES in Scripts/gitops/gitops_init.py."
        )
    enc_file.write_text(template)
    print_status(
        f"[INFO] {rel}: sealed to an unavailable age key; regenerated from template",
        "INFO",
    )
    return True


def _sops_encrypt(path: Path, sops_yaml: Path, age_key_file: Path) -> None:
    env = {**os.environ, "SOPS_AGE_KEY_FILE": str(age_key_file)}
    result = subprocess.run(
        ["sops", "--encrypt", "--in-place", str(path)],
        env=env, capture_output=True, text=True
    )
    if result.returncode != 0:
        raise RuntimeError(f"SOPS encryption failed for {path}:\n{result.stderr}")


def render_app_secret_manifests(project_root: Path, domain: str) -> str:
    """Render the application Secret manifests as a single plaintext, multi-document
    YAML stream, built from the canonical store using the same templates and
    placeholder substitution as the (now removed) gitops/*.enc.yaml files.

    This is the out-of-band delivery path: the bootstrap passes the result to the
    `app-secrets` Ansible role, which `kubectl apply`s it directly into the
    cluster. Secrets therefore never need to be committed to Git during a
    deployment. Reused for re-delivery after rotation.
    """
    from Scripts.security.canonical_store import get_canonical_store

    store = get_canonical_store(project_root)
    previous_domain = store.get_cluster_domain()
    replacements = _get_or_generate_secrets(project_root, domain, previous_domain)
    replacements["example.com"] = domain
    replacements["${DOMAIN}"] = domain

    documents: list[str] = []
    for template in _DEFAULT_TEMPLATES.values():
        text = template
        for placeholder, value in replacements.items():
            text = text.replace(placeholder, value)
        documents.append(text.rstrip("\n"))
    return "\n---\n".join(documents) + "\n"


# Namespaces the application secrets land in. Pre-created on apply because the
# secrets may arrive before Flux has reconciled the namespace.yaml manifests.
# (flux-system, target of stalwart-dns-vars, always exists by this point.)
# THIS LIST MUST STAY IN STEP WITH TWO OTHERS: the namespace loop of the
# `app-secrets` Ansible role, and the Garage flow matrix of cilium_sso.md §7.2.
# Tests/test_garage.py ties the first two together — before that test, nothing
# related them, and a Secret delivered without a matching egress rule (or the
# reverse) only shows up at the first real use of the bucket.
_SECRET_NAMESPACES = (
    "external-dns", "cert-manager", "authentik", "headlamp", "nextcloud", "stalwart",
    "jitsi", "traefik", "crowdsec",
    # Garage S3 consumers (§7). Pre-created here because the consuming
    # workloads land in later lots — 4 for CNPG, 13 for the log
    # store — while the credentials are delivered by this one.
    "cnpg-system", "observability",
)


def apply_app_secrets(
    domain: str | None = None,
    project_root: Path | None = None,
    print_status=None,
) -> None:
    """Render the application secrets and apply them directly to the running
    cluster via kubectl (out-of-band, no Git commit). This mirrors the
    `app-secrets` Ansible role used at bootstrap, so secrets can be rotated and
    propagated to the cluster WITHOUT re-bootstrapping.

    Requires kubectl access (KUBECONFIG env, ~/.kube/config, or
    Kube/noah-cluster.yaml). Idempotent: namespaces and Secrets are applied.
    """
    # Reuses the kubeconfig resolution already used by `noah flux ...`.
    from Scripts.cluster_create.flux_utils import _require_kubeconfig
    from Scripts.security.canonical_store import get_canonical_store
    from Scripts.utils.paths import NOAH_PATHS

    if project_root is None:
        project_root = NOAH_PATHS["root_dir"]

    store = get_canonical_store(project_root)
    domain = domain or store.get_cluster_domain()
    if not domain:
        raise RuntimeError(
            "No domain provided and none recorded in the canonical store. "
            "Pass an explicit --domain."
        )

    _require_kubeconfig()  # sets KUBECONFIG in env or raises

    ns_docs = "\n---\n".join(
        f"apiVersion: v1\nkind: Namespace\nmetadata:\n  name: {ns}"
        for ns in _SECRET_NAMESPACES
    )
    # Namespaces first so a single apply creates them before the namespaced Secrets.
    manifest = ns_docs + "\n---\n" + render_app_secret_manifests(project_root, domain)

    result = subprocess.run(
        ["kubectl", "apply", "-f", "-"],
        input=manifest, text=True, capture_output=True,
    )
    if result.returncode != 0:
        raise RuntimeError(f"kubectl apply failed:\n{result.stderr}")
    if print_status:
        for line in result.stdout.strip().splitlines():
            print_status(f"[SUCCESS] {line}", "SUCCESS")


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def setup_gitops(
    domain: str,
    project_root: Path,
    print_status,
    node_public_ip: str | None = None,
    with_stalwart: bool | None = None,
    with_jitsi: bool | None = None,
    with_backups: bool | None = None,
    with_nextcloud: bool | None = None,
    profile: str | None = None,
    with_crowdsec: bool | None = None,
) -> None:
    """
    Prepare the gitops/ subdirectory in-place: substitute domain, fill secrets,
    and SOPS-encrypt. Idempotent — decrypts existing encrypted files before
    re-filling so re-runs with different domains or rotated secrets work cleanly.

    When `node_public_ip` is provided, the ${NODE_PUBLIC_IP} placeholder (used by
    Traefik's ingressEndpoint) is substituted too, so external-dns
    publishes DNS records pointing at the node's fixed public IP.

    `profile` ("minimal" or "full") chooses the optional applications in the
    Flux reconciliation graph; `with_nextcloud`, `with_stalwart` and `with_jitsi`
    override it one by one. Where neither decides (None), the current choice is
    kept, so a later run cannot add or prune an application by omission.

    `with_backups` lists the daily backups to Garage. None, the default, lists
    them as soon as `garage provision` has recorded where Garage is: without
    that address their network policy is invalid and fails all of apps-extra.
    True is refused until then.

    `with_crowdsec` adds or removes CrowdSec and its WAF (DESIGN.md W); None keeps
    the choice, which is "on" in a fresh clone.

    After running, commit and push the NOAH repo so Flux can reconcile:
        git add gitops/ && git commit -m 'chore: update GitOps configuration'
        git push origin main
    """
    gitops_dir = project_root / "gitops"
    if not gitops_dir.exists():
        raise RuntimeError(
            "gitops/ directory not found in project root. "
            "Expected the GitOps manifests at gitops/."
        )

    # Toggle the opt-in apps before touching any *.enc.yaml, so a broken
    # gitops/ tree fails here rather than inside the plaintext window below.
    choices = {"nextcloud": with_nextcloud, "stalwart": with_stalwart, "jitsi": with_jitsi}
    if profile:
        choices = {app: app in PROFILES[profile] if enabled is None else enabled
                   for app, enabled in choices.items()}
    # Flux would delete the namespace of an application left out, data included.
    removed = [app.capitalize() for app in _STATEFUL_APPS
               if choices[app] is False and app_enabled(gitops_dir, app)]
    if removed:
        from Scripts.security.canonical_store import get_canonical_store
        if get_canonical_store(project_root).is_cluster_deployed():
            raise RuntimeError(
                f"{' and '.join(removed)} cannot be left out: the cluster is deployed, and "
                "this would delete the data. Nothing was changed. The choice is made before "
                "`cluster bootstrap`; it opens again after `cluster destroy` or "
                "`garage infra destroy`."
            )
    for app, enabled in choices.items():
        if enabled is not None:
            _set_app_enabled(gitops_dir, app, enabled, print_status)
    if with_crowdsec is not None:
        _set_app_enabled(gitops_dir, "crowdsec", with_crowdsec, print_status,
                         kustomizations=("infrastructure",))
    if crowdsec_enabled(gitops_dir):
        from Scripts.security.canonical_store import get_canonical_store
        # A first install needs nothing: bootstrap delivers the Secret.
        if get_canonical_store(project_root).is_cluster_deployed():
            print_status("[WARN] CrowdSec: if this cluster does not run it yet, run `secrets "
                         "apply` BEFORE the push. Without its Secret, every site answers 404",
                         "WARN")
    if with_backups is not False:
        from Scripts.security.canonical_store import get_canonical_store
        garage_known = bool(get_canonical_store(project_root).get_garage_endpoint())
        if with_backups and not garage_known:
            raise RuntimeError(
                "Backups need Garage, and no address is recorded. Run `garage deploy` "
                "(with TLS), then `garage provision`, first."
            )
        if not garage_known:
            print_status("[WARN] No Garage recorded: this deployment has NO BACKUP", "WARN")
        with_backups = garage_known
    _set_backups(gitops_dir, with_backups, print_status)

    age_key_file = project_root / "Age" / "keys.txt"

    # Read the domain the previous run wrote (if any) so step 1 and step 4 can
    # rewrite files that were already filled with a different domain. Falls
    # back to inferring from existing files when the store has no record (e.g.
    # files were filled before this rotation feature existed).
    from Scripts.security.canonical_store import get_canonical_store
    store = get_canonical_store(project_root)
    previous_domain = store.get_cluster_domain() or _infer_previous_domain(
        gitops_dir, domain
    )
    # 1. Node public IP is intentionally NOT substituted into files here. Both
    # ${DOMAIN} and ${NODE_PUBLIC_IP} are left for Flux to substitute at apply
    # time from the cluster-vars ConfigMap (Kustomization postBuild.substituteFrom),
    # so committed manifests stay environment-agnostic. The operator-provided IP
    # is recorded in the canonical store (below) and seeded into cluster-vars by
    # the flux-bootstrap Ansible role at deploy time.

    # 2. Load secrets
    print_status("[INFO] Loading secrets from canonical store...", "INFO")
    replacements = _get_or_generate_secrets(project_root, domain, previous_domain)
    replacements["example.com"] = domain
    replacements["${DOMAIN}"] = domain
    print_status("[SUCCESS] Secrets loaded", "SUCCESS")

    # Steps 3–6 modify *.enc.yaml files in place. Between decrypt (step 3) and
    # encrypt (step 6) they hold plaintext secrets on disk — if the process
    # crashes there, the user could accidentally `git add` and commit secrets.
    # The try/except below guarantees that no .enc.yaml is left in a plaintext
    # state when this function exits, by restoring the original ciphertext
    # (for files we successfully decrypted) or the placeholder template (for
    # files that had to be regenerated because their key was rotated).
    #
    # Crash-recovery records — also reused by step 6 for idempotency.
    original_ciphertext: dict[Path, bytes] = {}
    regenerated_templates: dict[Path, str] = {}
    completed: set[Path] = set()

    try:
        # 3. Decrypt or regenerate. SOPS uses a random IV per encryption, so
        # re-encrypting the same plaintext yields different ciphertext and
        # dirties git. To keep no-op re-runs clean, snapshot original ciphertext
        # for files we can still decrypt; step 6 reuses it when plaintext is
        # unchanged. For files sealed to an unreachable key, capture the
        # template instead — that's the only safe rollback target.
        for enc_file in gitops_dir.rglob("*.enc.yaml"):
            if _is_sops_encrypted(enc_file):
                snapshot = enc_file.read_bytes()
                regenerated = _decrypt_or_regenerate(
                    enc_file, gitops_dir, age_key_file, print_status
                )
                if regenerated:
                    regenerated_templates[enc_file] = enc_file.read_text()
                else:
                    original_ciphertext[enc_file] = snapshot

        plaintext_before_fill: dict[Path, bytes] = {
            f: f.read_bytes() for f in original_ciphertext
        }

        # 4. Fill *.enc.yaml placeholders
        for enc_file in gitops_dir.rglob("*.enc.yaml"):
            _fill_file(enc_file, replacements)
        print_status("[SUCCESS] Filled secret placeholders in *.enc.yaml files", "SUCCESS")

        # 5. Write .sops.yaml
        age_pub = _age_public_key(project_root)
        _write_sops_yaml(gitops_dir, age_pub)
        print_status("[SUCCESS] Generated .sops.yaml", "SUCCESS")

        # 6. SOPS-encrypt each *.enc.yaml — but if the plaintext didn't change
        # versus the previous run, restore the original ciphertext to avoid the
        # spurious git diff that a fresh IV would cause.
        sops_yaml = gitops_dir / ".sops.yaml"
        unchanged = 0
        for enc_file in gitops_dir.rglob("*.enc.yaml"):
            if enc_file in original_ciphertext:
                if enc_file.read_bytes() == plaintext_before_fill[enc_file]:
                    enc_file.write_bytes(original_ciphertext[enc_file])
                    completed.add(enc_file)
                    unchanged += 1
                    continue
            _sops_encrypt(enc_file, sops_yaml, age_key_file)
            completed.add(enc_file)
            print_status(f"[SUCCESS] Encrypted {enc_file.relative_to(gitops_dir)}", "SUCCESS")
        if unchanged:
            print_status(
                f"[INFO] {unchanged} file(s) unchanged — kept existing ciphertext (no git churn)",
                "INFO",
            )
    except BaseException:
        # Best-effort restoration so no plaintext .enc.yaml survives a crash
        # or Ctrl-C. Snapshots return files to byte-identical pre-run state;
        # templates leave regenerated files as plain placeholders (no secrets).
        for f, blob in original_ciphertext.items():
            if f in completed:
                continue
            try:
                f.write_bytes(blob)
            except OSError as restore_err:
                print_status(f"[WARN] Failed to restore {f}: {restore_err}", "WARN")
        for f, template in regenerated_templates.items():
            if f in completed:
                continue
            try:
                f.write_text(template)
            except OSError as restore_err:
                print_status(f"[WARN] Failed to restore {f}: {restore_err}", "WARN")
        print_status(
            "[ERROR] setup_gitops failed; .enc.yaml files restored to pre-run state",
            "ERROR",
        )
        raise

    # Record the domain so the next run can rewrite files that were filled
    # with this value if --domain changes.
    if store.get_cluster_domain() != domain:
        store.set_cluster_domain(domain)
    # Same for the node public IP, so a later run can swap it if the address changes.
    if node_public_ip and store.get_node_public_ip() != node_public_ip:
        store.set_node_public_ip(node_public_ip)
