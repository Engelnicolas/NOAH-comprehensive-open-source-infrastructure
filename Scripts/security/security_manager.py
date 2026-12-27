#!/usr/bin/env python3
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
NOAH Unified Security Manager
Comprehensive security management for NOAH infrastructure including:
- Secure password generation and rotation
- SOPS/Age encryption for git storage  
- Kubernetes secret management
- TLS certificate generation
- Security validation and compliance
"""

import os
import secrets
import string
import subprocess
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

import yaml

# Module-level so the `except InsecureStoreError: raise` clauses below always
# resolve the name, even if a local import were to fail.
from Scripts.security.canonical_store import InsecureStoreError


# Garage S3 consumers: service name in the canonical store -> bucket (§6.1).
#
# ONE KEY PER BUCKET, NEVER A SHARED KEY. Garage distinguishes only read /
# write / owner: granting write grants deletion. Per-key partitioning limits
# the blast radius of a compromise; it does not cancel it — that is what the
# ZFS snapshots are for.
#
# These keys are DELIVERED TO THE CLUSTER on purpose: that is their reason for
# being, and their compromise is an accepted risk covered by §10 of the state
# map. They are not to be confused with the `owner` key, which stays in secret
# domain 3 (Scripts/garage/admin_store.py).
GARAGE_S3_SERVICES: dict[str, str] = {
    "garage-nextcloud": "nextcloud-objects",   # primary object storage, lot 5
    "garage-pgwal":     "pg-wal",              # CNPG / Barman WAL, lot 4
    "garage-backup":    "backups",             # restic: databases, files, mail
    "garage-gitmirror": "git-mirror",          # §13.1 — keeps gitops/ in class R
    "garage-logs":      "logs",                # audit retention, lot 13
}

#: Applications with a restic repository (gitops/apps-extra/backup/<app>/).
BACKUP_APPS = ("authentik", "nextcloud", "stalwart")


class NoahSecurityManager:
    """Unified security manager for NOAH infrastructure"""
    
    def __init__(self, config_loader=None, project_root=None):
        """Initialize the security manager
        
        Args:
            config_loader: Optional configuration loader (for backward compatibility)
            project_root: Project root directory (auto-detected if not provided)
        """
        self.project_root = Path(project_root) if project_root else Path(__file__).parent.parent.parent
        self.config = config_loader
        
        # Directory structure
        self.secrets_dir = self.project_root / "Secrets"
        self.age_dir = self.project_root / "Age"
        self.helm_dir = self.project_root / "Helm"
        self.certs_dir = self.project_root / "Certificates"
        
        # Initialize directories
        for directory in [self.secrets_dir, self.age_dir, self.certs_dir]:
            directory.mkdir(exist_ok=True)
            
        # Configuration files
        self.age_key_file = self.age_dir / "keys.txt"
        self.sops_config = self.project_root / ".sops.yaml"
        
        # Ensure Age key exists
        if not self.age_key_file.exists():
            print("⚠️  Age key not found. Run 'initialize_encryption()' to set up SOPS/Age encryption.")

    # ================================
    # CORE PASSWORD GENERATION
    # ================================
    
    def generate_secure_password(self, length=32, include_special=True):
        """Generate a cryptographically secure password
        
        Args:
            length: Password length (default: 32)
            include_special: Include special characters (default: True)
            
        Returns:
            Secure random password string
        """
        chars = string.ascii_letters + string.digits
        if include_special:
            chars += "!@#$%^&*()-_=+[]{}|;:,.<>?"
        
        # Ensure at least one character from each category
        password = [
            secrets.choice(string.ascii_lowercase),
            secrets.choice(string.ascii_uppercase),
            secrets.choice(string.digits)
        ]

        if include_special:
            password.append(secrets.choice("!@#$%^&*"))

        # Fill the rest randomly
        for _ in range(length - len(password)):
            password.append(secrets.choice(chars))

        # Shuffle the password
        secrets.SystemRandom().shuffle(password)
        return ''.join(password)

    def generate_garage_access_key_id(self):
        """Garage-shaped S3 access key id: `GK` + 24 hex characters (§6.2).

        generate_secure_password() emits arbitrary alphanumerics and DOES NOT
        fit: `garage key import` is fed these values verbatim, and a value
        outside the shape Garage itself emits risks being refused at import
        (reservation V6b). The flow is deliberately inverted with respect to
        `key create` — NOAH generates, persists, then imposes on Garage, so
        the canonical store stays the source of truth and no secret can ever
        become unreadable after creation.
        """
        return "GK" + secrets.token_hex(12)

    def generate_garage_secret_key(self):
        """Garage-shaped S3 secret key: 64 hex characters (§6.2)."""
        return secrets.token_hex(32)

    def generate_dkim_private_key(self):
        """Generate an RSA-2048 private key (PEM) for DKIM signing.

        Only the private key is stored; the public TXT record value is
        derived from it at render time (Scripts/gitops/gitops_init.py),
        so the pair can never drift apart.
        """
        result = subprocess.run(
            ['openssl', 'genpkey', '-algorithm', 'RSA',
             '-pkeyopt', 'rsa_keygen_bits:2048'],
            capture_output=True, text=True
        )
        if result.returncode != 0:
            raise Exception(f"Failed to generate DKIM key: {result.stderr}")
        return result.stdout


    # ================================
    # SERVICE-SPECIFIC SECRETS
    # ================================
    
    def _service_generators(self, service_name) -> dict[str, Callable[[], str]]:
        """Per-service secret keys and the generator for each.

        Single source of truth shared by generate_service_secrets() and
        rotate_service_secrets_canonical(), so a service can never end up
        generatable but silently not rotatable.

        Args:
            service_name: Service name ('authentik', 'nextcloud', ...)

        Returns:
            mapping key -> generator, empty for an unknown service
        """
        required: dict[str, Callable[[], str]] = {}
        if service_name == 'authentik':
            required = {
                'secret_key': lambda: self.generate_secure_password(50, include_special=False),
                'bootstrap_password': lambda: self.generate_secure_password(24),
                'bootstrap_token': lambda: self.generate_secure_password(50, include_special=False),
                'postgresql_password': lambda: self.generate_secure_password(32),
                'redis_password': lambda: self.generate_secure_password(32),
                'oidc_client_secret': lambda: self.generate_secure_password(32, include_special=False),
                'jwt_signing_key': lambda: self.generate_secure_password(64, include_special=False),
                'session_secret': lambda: self.generate_secure_password(32),
                'email_password': lambda: self.generate_secure_password(24)
            }
        elif service_name == 'cilium':
            required = {
                'hubble_tls_key': lambda: self.generate_secure_password(32, include_special=False),
                'cluster_mesh_key': lambda: self.generate_secure_password(32, include_special=False),
                'ca_key_passphrase': lambda: self.generate_secure_password(24)
            }
        elif service_name == 'headlamp':
            required = {
                'oidc_client_id': lambda: 'headlamp',  # Fixed client ID for Authentik provider
                'oidc_client_secret': lambda: self.generate_secure_password(40, include_special=False),
            }
        elif service_name == 'hubble-ui':
            required = {
                'proxy_client_id': lambda: 'hubble-ui',  # Fixed client ID for Authentik proxy provider
                'proxy_client_secret': lambda: self.generate_secure_password(40, include_special=False),
                'cookie_secret': lambda: self.generate_secure_password(32, include_special=False),
            }
        elif service_name == 'nextcloud':
            # No special characters: db/redis passwords are interpolated into
            # unquoted URLs and YAML scalars by the Nextcloud chart.
            required = {
                'admin_password': lambda: self.generate_secure_password(24, include_special=False),
                'db_password': lambda: self.generate_secure_password(32, include_special=False),
                'db_root_password': lambda: self.generate_secure_password(32, include_special=False),
                'redis_password': lambda: self.generate_secure_password(32, include_special=False),
                'oidc_client_id': lambda: 'nextcloud',  # Fixed client ID for Authentik provider
                'oidc_client_secret': lambda: self.generate_secure_password(40, include_special=False),
            }
        elif service_name == 'stalwart':
            required = {
                'admin_password': lambda: self.generate_secure_password(32, include_special=False),
                'oidc_client_id': lambda: 'stalwart',  # Fixed client ID for Authentik provider
                'oidc_client_secret': lambda: self.generate_secure_password(40, include_special=False),
                'dkim_private_key': self.generate_dkim_private_key,
            }
        elif service_name == 'jitsi':
            required = {
                'jwt_app_secret': lambda: self.generate_secure_password(48, include_special=False),
                'jicofo_auth_password': lambda: self.generate_secure_password(32, include_special=False),
                'jvb_auth_password': lambda: self.generate_secure_password(32, include_special=False),
                'turn_secret': lambda: self.generate_secure_password(48, include_special=False),
            }
        elif service_name == 'crowdsec':
            required = {
                'bouncer_key': lambda: self.generate_secure_password(48, include_special=False),
            }
        elif service_name == 'backup':
            # One password per application: the credentials of one namespace do
            # not decrypt the backups of the others.
            required = {
                f'{app}_password': lambda: self.generate_secure_password(48, include_special=False)
                for app in BACKUP_APPS
            }
        elif service_name in GARAGE_S3_SERVICES:
            # Generated HERE and imported into Garage afterwards (G2). What
            # this removes is the fragile point the specification set out to
            # avoid: an S3 secret is NOT readable back after creation, so any
            # interruption between `key create` and persistence would leave a
            # permanently inaccessible bucket. That failure mode does not exist
            # here — if the import fails, the secret is already in the store and
            # the operation replays identically.
            required = {
                'access_key_id': self.generate_garage_access_key_id,
                'secret_access_key': self.generate_garage_secret_key,
            }
        elif service_name == 'cloudflare':
            # api_token cannot be auto-generated — stored empty until set via set-cloudflare-token
            required = {
                'api_token': lambda: '',
            }
        else:
            # Unknown service -> no keys (extensibility point)
            return {}
        return required

    def generate_service_secrets(self, service_name):
        """Generate or retrieve deterministic secrets for a service.

        Secrets are now sourced from a canonical encrypted store to ensure
        consistent values across Helm, Ansible, and any regeneration calls.

        Args:
            service_name: Service name ('authentik', 'cilium', etc.)

        Returns:
            dict of service-specific secrets (stable once created)
        """
        try:
            from Scripts.security.canonical_store import get_canonical_store
            store = get_canonical_store(self.project_root)
        except InsecureStoreError:
            # Falling back to "ephemeral generation" here would silently drop
            # the very secrets the lock is protecting.
            raise
        except Exception as e:
            print(f"[WARNING] Canonical secrets store unavailable ({e}) - falling back to ephemeral generation")
            store = None

        required = self._service_generators(service_name)
        if not required:
            return {}

        if store:
            secrets_dict = store.ensure_service_entries(service_name, required)
            return secrets_dict
        else:
            # Fallback (non-persistent) - generate all now
            return {k: gen() for k, gen in required.items()}

    def rotate_service_secrets_canonical(self, service_name: str, rotate_keys: list | None = None) -> dict[str, str]:
        """Rotate selected secrets in the canonical store.

        Args:
            service_name: target service
            rotate_keys: list of keys to rotate (None = all for service)
        Returns:
            Updated secrets dict
        """
        if service_name == 'backup':
            # The store keeps no previous value: every existing backup would
            # become unreadable, for good.
            print("[ERROR] Backup passwords cannot be rotated: existing backups "
                  "would be lost. See docs/OPERATIONS_GUIDE.md, Backups.")
            return {}
        try:
            from Scripts.security.canonical_store import get_canonical_store
            store = get_canonical_store(self.project_root)
        except InsecureStoreError:
            raise
        except Exception as e:
            print(f"[ERROR] Cannot rotate canonical secrets (store unavailable): {e}")
            return {}

        # We need raw data access for metadata updates
        services_root = store.data.get('services', {})
        existing_full = services_root.get(service_name, {})
        # Produce simplified map for return later
        existing_simple = store.get_service_secrets(service_name)
        if not existing_full:
            print(f"[WARNING] No existing secrets for {service_name}; generating instead of rotating")
            return self.generate_service_secrets(service_name)

        # Ensure the service exists in the store, then reuse the single
        # generator definition so every generatable service is rotatable.
        self.generate_service_secrets(service_name)
        gen_mapping = self._service_generators(service_name)

        targets = rotate_keys or list(gen_mapping.keys())
        rotated_count = 0
        for key in targets:
            if key not in gen_mapping:
                print(f"[WARNING] Key '{key}' not recognized for service {service_name}")
                continue
            new_val = gen_mapping[key]()
            entry = existing_full.get(key)
            if isinstance(entry, dict):
                entry['value'] = new_val
                entry['version'] = (entry.get('version') or 1) + 1
                entry['rotated_at'] = datetime.now(timezone.utc).isoformat()
            else:
                # Legacy string
                existing_full[key] = {
                    'value': new_val,
                    'version': 2,
                    'rotated_at': datetime.now(timezone.utc).isoformat()
                }
            existing_simple[key] = new_val
            rotated_count += 1
        if rotated_count:
            try:
                # Integrity will be recomputed on save
                store.save()
                print(f"[INFO] Rotated {rotated_count} secret(s) for {service_name} in canonical store")
            except Exception as e:
                print(f"[ERROR] Failed to persist rotated secrets: {e}")
        return existing_simple

    # ================================
    # KUBERNETES SECRET MANAGEMENT
    # ================================

    # ================================
    # SOPS/AGE ENCRYPTION (Git Storage)
    # ================================
    
    def initialize_encryption(self):
        """Initialize Age encryption for SOPS"""
        if self.age_key_file.exists():
            print(f"✅ Age key already exists at {self.age_key_file}")
            return self._get_public_key()
            
        try:
            # Generate new Age key
            result = subprocess.run(['age-keygen'], capture_output=True, text=True)
            
            if result.returncode == 0:
                self.age_key_file.write_text(result.stdout)
                os.chmod(self.age_key_file, 0o600)
                print(f"✅ Age key generated: {self.age_key_file}")
                
                # Extract and return public key
                public_key = self._get_public_key()
                self.configure_sops()
                return public_key
            else:
                raise Exception(f"Failed to generate Age key: {result.stderr}")
        except FileNotFoundError:
            print("⚠️  Age not found. Install with: https://github.com/FiloSottile/age")
            return None
    
    def _get_public_key(self) -> str:
        """Extract public key from Age key file"""
        if not self.age_key_file.exists():
            raise Exception("Age key file not found. Run initialize_encryption() first.")
            
        content = self.age_key_file.read_text()
        for line in content.split('\n'):
            if line.startswith('# public key:'):
                return line.split(':')[1].strip()
        raise Exception("Could not find public key in Age key file")
    
    def configure_sops(self):
        """Configure SOPS with Age encryption"""
        try:
            public_key = self._get_public_key()
            
            sops_config = {
                'creation_rules': [
                    {
                        'path_regex': '.*\\.enc\\.yaml$',
                        'age': public_key
                    },
                    {
                        'path_regex': '.*\\.enc\\.json$', 
                        'age': public_key
                    }
                ]
            }
            
            with open(self.sops_config, 'w') as f:
                yaml.dump(sops_config, f)
            
            print(f"✅ SOPS configuration: {self.sops_config}")
        except Exception as e:
            print(f"⚠️  SOPS configuration failed: {e}")
    


    # ================================
    # UTILITY METHODS
    # ================================
    
    
    def generate_tls_certificates(self, domain: str):
        """Generate self-signed TLS certificates for a domain using openssl"""
        import os
        import subprocess
        
        certs_dir = self.project_root / "Certificates"
        certs_dir.mkdir(exist_ok=True)
        
        ca_cert_path = certs_dir / "ca.crt"
        ca_key_path = certs_dir / "ca.key"
        wildcard_cert_path = certs_dir / f"*.{domain}.crt"
        wildcard_key_path = certs_dir / f"*.{domain}.key"
        
        print(f"🔐 Generating TLS certificates for domain: {domain}")
        
        # Check if openssl is available
        try:
            subprocess.run(['openssl', 'version'], capture_output=True, check=True)
        except (subprocess.CalledProcessError, FileNotFoundError):
            raise Exception("OpenSSL is required for certificate generation. Please install openssl.")
        
        # Generate CA certificate if it doesn't exist
        if not ca_cert_path.exists() or not ca_key_path.exists():
            print("   Generating CA certificate...")
            
            # Generate CA private key
            result = subprocess.run([
                'openssl', 'genrsa', '-out', str(ca_key_path), '4096'
            ], capture_output=True, text=True)
            
            if result.returncode != 0:
                raise Exception(f"Failed to generate CA key: {result.stderr}")
            
            # Set proper permissions on CA key
            os.chmod(ca_key_path, 0o600)
            
            # Generate self-signed CA certificate
            result = subprocess.run([
                'openssl', 'req', '-new', '-x509', '-key', str(ca_key_path),
                '-sha256', '-subj', '/C=US/ST=CA/O=NOAH/CN=NOAH CA',
                '-days', '3650', '-out', str(ca_cert_path)
            ], capture_output=True, text=True)
            
            if result.returncode != 0:
                raise Exception(f"Failed to generate CA certificate: {result.stderr}")
            
            os.chmod(ca_cert_path, 0o644)
            print(f"   ✅ CA certificate generated: {ca_cert_path}")
        else:
            print(f"   ✅ CA certificate exists: {ca_cert_path}")
        
        # Generate wildcard certificate for the domain
        print(f"   Generating wildcard certificate for *.{domain}...")
        
        # Generate private key for wildcard certificate
        result = subprocess.run([
            'openssl', 'genrsa', '-out', str(wildcard_key_path), '2048'
        ], capture_output=True, text=True)
        
        if result.returncode != 0:
            raise Exception(f"Failed to generate wildcard key: {result.stderr}")
        
        os.chmod(wildcard_key_path, 0o600)
        
        # Generate certificate signing request
        csr_path = certs_dir / f"*.{domain}.csr"
        result = subprocess.run([
            'openssl', 'req', '-new', '-key', str(wildcard_key_path),
            '-subj', f'/C=US/ST=CA/O=NOAH/CN=*.{domain}',
            '-out', str(csr_path)
        ], capture_output=True, text=True)
        
        if result.returncode != 0:
            raise Exception(f"Failed to generate CSR: {result.stderr}")
        
        # Sign the certificate with CA
        result = subprocess.run([
            'openssl', 'x509', '-req', '-in', str(csr_path),
            '-CA', str(ca_cert_path), '-CAkey', str(ca_key_path),
            '-CAcreateserial', '-out', str(wildcard_cert_path),
            '-days', '365', '-sha256'
        ], capture_output=True, text=True)
        
        if result.returncode != 0:
            raise Exception(f"Failed to sign wildcard certificate: {result.stderr}")
        
        os.chmod(wildcard_cert_path, 0o644)
        
        # Clean up CSR file
        csr_path.unlink(missing_ok=True)
        
        print(f"   ✅ Wildcard certificate generated: {wildcard_cert_path}")
        print(f"✅ TLS certificates generated successfully for {domain}")
        
        return {
            'ca_cert': str(ca_cert_path),
            'ca_key': str(ca_key_path),
            'wildcard_cert': str(wildcard_cert_path),
            'wildcard_key': str(wildcard_key_path)
        }
    
    def validate_age_setup(self):
        """Validate Age/SOPS encryption setup"""
        issues = []
        
        if not self.age_key_file.exists():
            issues.append("Age key file missing")
        if not self.sops_config.exists():
            issues.append("SOPS configuration missing")
            
        if issues:
            print(f"⚠️  Encryption setup issues: {', '.join(issues)}")
            print("   Run: manager.initialize_encryption()")
            return False
        
        print("✅ Age/SOPS encryption properly configured")
        return True
    
    def scan_security(self):
        """Scan for hardcoded passwords and security issues"""
        print("🔍 Scanning for security issues...")
        issues = []
        
        # Patterns that indicate potential hardcoded credentials
        dangerous_patterns = [
            r'password\s*[:=]\s*["\'][^"\']{3,}["\']',
            r'passwd\s*[:=]\s*["\'][^"\']{3,}["\']', 
            r'secret\s*[:=]\s*["\'][^"\']{8,}["\']',
            r'AdminPass123',
            r'postgres123',
            r'authentik.*password.*["\'][^"\']{3,}["\']',
            r'value:\s*["\'][^"\']*password[^"\']*["\']',
            r'USER.*value:\s*["\']admin;[^"\']+["\']'
        ]
        
        # Safe patterns (these are OK)
        safe_patterns = [
            r'password.*""',  # Empty passwords
            r'password.*lookup\(',  # Ansible password lookup
            r'lookup\(.*password.*\)',  # Ansible password lookup
            r'password.*\{\{.*\}\}',  # Template variables
            r'password.*valueFrom',  # Kubernetes secret references
            r'password.*existingSecret',  # External secret references
            r'existingSecret.*:',  # Secret references in YAML
            r'#.*password',  # Comments
            r'r["\'].*["\']',  # Regex patterns
            r'AdminPass123.*,',  # Regex pattern definitions
            r'postgres123.*,',  # Regex pattern definitions
            r'bind_password.*\$\{.*\}',  # Environment variable references
            r'\*\*.*Before.*\*\*:',  # Documentation before/after examples
            r'❌.*Before.*:',  # Documentation examples
            r'✅.*After.*:',  # Documentation examples
        ]
        
        # Get files to scan
        import glob
        import re
        extensions = ['*.py', '*.yaml', '*.yml', '*.json', '*.sh', '*.md']
        excluded_patterns = ['*.backup.*', '*.temp.*', '__pycache__', '.git', 'node_modules', '*.pyc']
        
        files = []
        for ext in extensions:
            files.extend(glob.glob(str(self.project_root / '**' / ext), recursive=True))
            
        # Filter out excluded patterns
        filtered_files = []
        for file_path in files:
            should_exclude = False
            for pattern in excluded_patterns:
                if pattern in file_path:
                    should_exclude = True
                    break
            if not should_exclude:
                filtered_files.append(file_path)
        
        # Scan files
        for file_path in filtered_files:
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                    lines = content.split('\n')
                    
                    for line_num, line in enumerate(lines, 1):
                        # Skip if it matches safe patterns
                        is_safe = any(re.search(pattern, line, re.IGNORECASE) for pattern in safe_patterns)
                        if is_safe:
                            continue
                            
                        # Check for dangerous patterns
                        for pattern in dangerous_patterns:
                            if re.search(pattern, line, re.IGNORECASE):
                                issues.append({
                                    'file': file_path,
                                    'line': line_num,
                                    'content': line.strip(),
                                    'type': 'hardcoded_credential'
                                })
            except Exception as e:
                print(f"⚠️  Error scanning {file_path}: {e}")
        
        if issues:
            print(f"🚨 Found {len(issues)} security issues:")
            for issue in issues:
                print(f"   {issue['file']}:{issue['line']} - {issue['content']}")
        else:
            print("✅ No hardcoded credentials found")
        
        return len(issues) == 0
    
    def list_secrets(self):
        """List all secret files in the project"""
        print("📁 NOAH Secret Files:")
        print(f"   Kubernetes secrets: {self.project_root / 'Secrets'}")
        for file in self.secrets_dir.glob("*.yaml"):
            print(f"     - {file.name}")
            
        print(f"   Canonical secrets store: {self.project_root / 'Secrets'}")
    
    def cleanup_temp_files(self):
        """Clean up temporary files"""
        temp_files = list(self.project_root.glob("**/*.temp.*"))
        for temp_file in temp_files:
            temp_file.unlink()
            print(f"🗑️  Removed: {temp_file}")
        
        if temp_files:
            print(f"✅ Cleaned up {len(temp_files)} temporary files")
        else:
            print("✅ No temporary files to clean")
    
    def cleanup_local_secrets(self):
        """Clean up local secrets and certificates after cluster destruction"""
        print("🗑️  Cleaning up local secrets and certificates...")
        cleaned_files = []
        
        # Clean up generated Kubernetes secrets
        if self.secrets_dir.exists():
            for secret_file in self.secrets_dir.glob("*.yaml"):
                if secret_file.is_file():
                    secret_file.unlink()
                    cleaned_files.append(str(secret_file))
                    print(f"   Removed: {secret_file.name}")
        
        # Clean up generated certificates (keep CA certificates)
        cert_dir = self.project_root / "Certificates"
        if cert_dir.exists():
            for cert_file in cert_dir.glob("*.*.*"):
                if cert_file.is_file():
                    cert_file.unlink()
                    cleaned_files.append(str(cert_file))
                    print(f"   Removed: {cert_file.name}")
        
        # Clean up temporary encrypted files
        for temp_file in self.project_root.rglob("*.temp.*"):
            if temp_file.is_file():
                    temp_file.unlink()
                    cleaned_files.append(str(temp_file))
                    print(f"   Removed: {temp_file.name}")
        
        if cleaned_files:
            print(f"✅ Cleaned up {len(cleaned_files)} local files")
        else:
            print("✅ No local files to clean")
        
        return cleaned_files
