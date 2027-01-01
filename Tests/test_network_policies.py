#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Static checks on the network baseline (gitops/network-policies/ and the
Stalwart policies shipped with gitops/apps-extra/stalwart/).

No cluster needed: these guard the failure modes that raise no error on a
cluster and only show up as a silent drop, or as a baseline that enforces
nothing.
"""

from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).parent.parent
BASELINE = REPO_ROOT / 'gitops/network-policies'
STALWART = REPO_ROOT / 'gitops/apps-extra/stalwart/networkpolicy.yaml'
# Host policy for the mail ports: listed only when Stalwart is enabled (F10).
STALWART_HOST = BASELINE / 'stalwart/host-policy.yaml'
# Jitsi is opt-in (J3): checked here whether listed or not.
JITSI = REPO_ROOT / 'gitops/apps-extra/jitsi/networkpolicy.yaml'
JITSI_HOST = BASELINE / 'jitsi/host-policy.yaml'
# Listed only when Nextcloud is (D20).
NEXTCLOUD = BASELINE / 'nextcloud/policy.yaml'
# Listed once Garage is provisioned; its variable is checked in test_backup.py.
BACKUP = REPO_ROOT / 'gitops/apps-extra/backup/common/networkpolicy.yaml'
POLICY_KINDS = {'CiliumNetworkPolicy', 'CiliumClusterwideNetworkPolicy'}
# The only variables a policy may use: those the flux-bootstrap role seeds into
# cluster-vars, which Flux substitutes into this Kustomization.
CLUSTER_VARS = {'OPERATOR_CIDR'}

# Ports of Kubernetes SERVICES that front a pod listening elsewhere. A policy
# is evaluated on the pod port: one of these as a destination towards the
# matching backend is an allow that matches nothing.
SERVICE_PORT_TRAPS = {
    # (destination label, value): pod port that must be used instead of 80
    ('k8s-app', 'hubble-ui'): '8081',
    ('app', 'cilium-auth-proxy'): '8080',
    ('app', 'stalwart'): '8080',
    ('app', 'web'): '8000',
    ('app', 'jitsi-auth'): '8081',
}


def _docs(path):
    return [d for d in yaml.safe_load_all(path.read_text()) if d]


def _baseline_files():
    listed = yaml.safe_load((BASELINE / 'kustomization.yaml').read_text())['resources']
    return [BASELINE / name for name in listed]


def _policy_files():
    files = [f for f in _baseline_files() if f.suffix == '.yaml']
    return files + [NEXTCLOUD, STALWART, STALWART_HOST, JITSI, JITSI_HOST]


def _all_policies():
    docs = []
    for path in _policy_files():
        docs += [d for d in _docs(path) if d.get('kind') in POLICY_KINDS]
    return docs


def _rules(policy):
    spec = policy['spec']
    return [('ingress', r) for r in spec.get('ingress', [])] + \
           [('egress', r) for r in spec.get('egress', [])]


def _ports(rule):
    return [p['port'] for tp in rule.get('toPorts', []) for p in tp.get('ports', [])]


class TestKustomizationWiring:
    def test_every_policy_file_is_listed(self):
        on_disk = {p.name for p in BASELINE.glob('*.yaml')} - {'kustomization.yaml'}
        listed = {p.name for p in _baseline_files() if p.suffix == '.yaml'}
        assert on_disk == listed

    def test_flux_applies_the_baseline_last(self):
        k = yaml.safe_load(
            (REPO_ROOT / 'clusters/production/network-policies.yaml').read_text())
        assert k['spec']['path'] == './gitops/network-policies'
        assert k['spec']['prune'] is True, 'prune is the rollback'
        depends = {d['name'] for d in k['spec']['dependsOn']}
        assert depends == {'infrastructure', 'cert-manager-issuers', 'apps', 'apps-extra'}

    def test_baseline_is_in_the_cluster_kustomization(self):
        k = yaml.safe_load(
            (REPO_ROOT / 'clusters/production/kustomization.yaml').read_text())
        assert 'network-policies.yaml' in k['resources']

    def test_baseline_is_not_under_infrastructure(self):
        """It would be reconciled by `infrastructure` and cut its own convergence."""
        assert not (REPO_ROOT / 'gitops/infrastructure/network-policies').exists()

    def test_stalwart_policies_ship_with_stalwart(self):
        listed = yaml.safe_load(
            (STALWART.parent / 'kustomization.yaml').read_text())['resources']
        assert STALWART.name in listed
        # A policy in the namespace of an optional app would fail the baseline.
        for path in (f for f in _baseline_files() if f.suffix == '.yaml'):
            for doc in _docs(path):
                assert doc['metadata'].get('namespace') not in ('nextcloud', 'stalwart', 'jitsi'), path.name


class TestDefaultDeny:
    @pytest.fixture
    def policy(self):
        (doc,) = _docs(BASELINE / 'default-deny.yaml')
        return doc

    def test_selects_every_endpoint(self, policy):
        assert policy['kind'] == 'CiliumClusterwideNetworkPolicy'
        assert policy['spec']['endpointSelector'] == {}

    def test_is_not_inert(self, policy):
        """`ingress: []` has no rule: Cilium then enables no default-deny at all."""
        assert policy['spec']['ingress'] == [{}]
        assert policy['spec']['egress'] == [{}]
        assert policy['spec']['enableDefaultDeny'] == {'ingress': True, 'egress': True}


class TestFirstInstall:
    def test_policies_outside_the_baseline_do_not_isolate(self):
        """They land before the baseline, which waits for their stage to be ready."""
        files = sorted(REPO_ROOT.glob('gitops/apps-extra/*/networkpolicy.yaml'))
        assert files
        for path in files:
            for policy in _docs(path):
                assert policy['spec'].get('enableDefaultDeny') == {
                    'ingress': False, 'egress': False}, f"{path}: {policy['metadata']['name']}"


class TestAllowRules:
    # Legitimately portless: the kubelet probes any container port (QH13), and
    # an ICMP rule has types instead of ports.
    PORTLESS = 'allow-host-to-pods'

    def test_no_rule_is_empty(self):
        """Outside default-deny, an empty rule is a mistake, not an allow."""
        for policy in _all_policies():
            name = policy['metadata']['name']
            if name == 'default-deny-all':
                continue
            for direction, rule in _rules(policy):
                assert rule, f"{name}: empty {direction} rule"
                if 'icmps' in rule:
                    continue
                if name == self.PORTLESS:
                    assert rule == {'fromEntities': ['host']}, name
                    continue
                assert _ports(rule), f"{name}: {direction} rule without port"

    def test_no_unsubstituted_variable(self):
        """Flux substitutes ${VAR}; a variable missing from cluster-vars breaks the apply."""
        import re
        seeded = (REPO_ROOT / 'Ansible/roles/flux-bootstrap/tasks/main.yml').read_text()
        for path in _policy_files():
            for var in re.findall(r'\$\{([A-Z_]+)\}', path.read_text()):
                assert var in CLUSTER_VARS, f'{path.name}: ${{{var}}}'
                assert f'--from-literal={var}=' in seeded, f'{var} is not seeded in cluster-vars'

    def test_cloud_metadata_is_never_allowed(self):
        for path in [*_policy_files(), BACKUP]:
            text = '\n'.join(l for l in path.read_text().splitlines()
                             if not l.lstrip().startswith('#'))
            assert '169.254.169.254' not in text, path.name

    def test_garage_admin_ports_are_never_allowed(self):
        """SSH, Garage RPC and admin API: the absence of an allow is the measure."""
        for policy in _all_policies():
            for _, rule in _rules(policy):
                if 'toCIDR' in rule or 'toCIDRSet' in rule:
                    assert not {'22', '3901', '3903'} & set(_ports(rule)), \
                        policy['metadata']['name']

    def test_policies_target_pod_ports_not_service_ports(self):
        for policy in _all_policies():
            for _, rule in _rules(policy):
                for selector in rule.get('toEndpoints', []):
                    labels = selector.get('matchLabels', {})
                    for (key, value), pod_port in SERVICE_PORT_TRAPS.items():
                        if labels.get(key) == value:
                            assert _ports(rule) == [pod_port], policy['metadata']['name']
            subject = policy['spec'].get('endpointSelector', {}).get('matchLabels', {})
            for (key, value), pod_port in SERVICE_PORT_TRAPS.items():
                if subject.get(key) == value:
                    for rule in policy['spec'].get('ingress', []):
                        assert '80' not in _ports(rule), policy['metadata']['name']

    def test_no_http_rule_towards_external_storage(self):
        """An http rule on S3 egress would put object names in Hubble flows."""
        for policy in _all_policies():
            for rule in policy['spec'].get('egress', []):
                if 'toCIDR' in rule or 'toCIDRSet' in rule:
                    for tp in rule.get('toPorts', []):
                        assert 'http' not in tp.get('rules', {}), policy['metadata']['name']

    def test_no_http_rule_in_front_of_oidc_url_builders(self):
        """DESIGN.md deviations 2 and 8: Envoy overwrites X-Forwarded-Proto, so
        a backend deriving OIDC URLs from it advertises or redirects to http://."""
        for policy in _all_policies():
            if policy['metadata'].get('namespace') not in {'authentik', 'headlamp'}:
                continue
            for rule in policy['spec'].get('ingress', []):
                sources = [s.get('matchLabels', {}) for s in rule.get('fromEndpoints', [])]
                if {'k8s:io.kubernetes.pod.namespace': 'traefik'} in sources:
                    for tp in rule.get('toPorts', []):
                        assert 'http' not in tp.get('rules', {}), policy['metadata']['name']


class TestTraefik:
    def test_flows_to_the_controller_use_its_pod_port(self):
        """The Service port is 443, the pod listens on 8443 (N6)."""
        seen = 0
        for policy in _all_policies():
            for rule in policy['spec'].get('egress', []):
                for dest in rule.get('toEndpoints', []):
                    if dest.get('matchLabels', {}).get('k8s:io.kubernetes.pod.namespace') == 'traefik':
                        assert _ports(rule) == ['8443'], policy['metadata']['name']
                        seen += 1
        assert seen

    def test_what_nginx_did_by_default_is_explicit(self):
        values = yaml.safe_load((REPO_ROOT / 'gitops/infrastructure/traefik/helmrelease.yaml')
                                .read_text())['spec']['values']
        websecure = values['ports']['websecure']
        assert websecure['transport']['respondingTimeouts']['readTimeout'] == '3600s'
        assert websecure['http']['middlewares'] == ['traefik-hsts@kubernetescrd']
        assert values['global']['aliasHeadersStrategy'] == 'delete'
        assert values['accessLog']['fields']['queryParameters']['defaultMode'] == 'drop'


class TestStalwartRelay:
    def test_unauthenticated_relay_is_open_to_exactly_three_senders(self):
        policies = [d for d in _docs(STALWART)
                    if d['metadata']['namespace'] == 'stalwart'
                    and d['spec'].get('endpointSelector', {}).get('matchLabels') == {'app': 'stalwart'}]
        (policy,) = policies
        relay_rules = [r for r in policy['spec']['ingress'] if '2525' in _ports(r)]
        (rule,) = relay_rules
        assert _ports(rule) == ['2525']
        assert 'fromEntities' not in rule
        senders = {s['matchLabels']['k8s:io.kubernetes.pod.namespace']: s['matchLabels']
                   for s in rule['fromEndpoints']}
        assert set(senders) == {'authentik', 'nextcloud', 'stalwart'}
        assert senders['stalwart']['app'] == 'backup-check'
        for labels in senders.values():
            assert len(labels) == 2, 'a namespace-wide sender would include any Job or sidecar pod'


class TestStalwartEgress:
    def test_https_is_open_to_the_spam_lists_and_the_web_interface_only(self):
        """Dropped, only a log line says so: no phishing lists, and no web interface
        after a restart once its 30-day copy has expired (M7)."""
        (policy,) = [d for d in _docs(STALWART) if d['metadata']['name'] == 'stalwart']
        (rule,) = [r for r in policy['spec']['egress'] if '443' in _ports(r)]
        assert _ports(rule) == ['443']
        assert set(rule) == {'toFQDNs', 'toPorts'}
        assert rule['toFQDNs'] == [{'matchName': name} for name in (
            'openphish.com', 'raw.githubusercontent.com', 'data.phishtank.com',
            'cdn.phishtank.com', 'disposable.github.io', 'gist.githubusercontent.com',
            'github.com', 'release-assets.githubusercontent.com')]

    def test_the_internet_is_otherwise_open_on_port_25_only(self):
        (policy,) = [d for d in _docs(STALWART) if d['metadata']['name'] == 'stalwart']
        world = [r for r in policy['spec']['egress'] if 'world' in r.get('toEntities', [])]
        assert [_ports(r) for r in world] == [['25']]


class TestCiliumHelmRelease:
    @pytest.fixture
    def values(self):
        hr = yaml.safe_load(
            (REPO_ROOT / 'gitops/infrastructure/cilium/helmrelease.yaml').read_text())
        return hr['spec']['values']

    def test_audit_mode_is_a_committed_value(self, values):
        """Posed with `cilium config`, Flux would revert it mid-audit."""
        assert 'policyAuditMode' in values

    def test_l7_visibility_is_enabled(self, values):
        assert values['l7Proxy'] is True
        metrics = values['hubble']['metrics']['enabled']
        assert any(m.startswith('http') for m in metrics)
        assert any(m.startswith('dns') for m in metrics)

    def test_bpf_masquerade_is_not_enabled(self, values):
        """With kubeProxyReplacement it enables eBPF host routing, which bypasses
        the netfilter NAT rule the Garage nodes egress through."""
        assert values.get('bpf', {}).get('masquerade') is not True

    def test_pod_range_is_explicit_and_matches_the_preflight(self, values):
        """Allocated once by the preflight: a HelmRelease stating another range
        would be silently ignored for the nodes already there."""
        (pod_cidr,) = values['ipam']['operator']['clusterPoolIPv4PodCIDRList']
        preflight = (REPO_ROOT / 'Ansible/roles/cilium-preflight/tasks/main.yml').read_text()
        assert f"ipam.operator.clusterPoolIPv4PodCIDRList={{{pod_cidr}}}" in preflight

    def test_pod_range_overlaps_no_infrastructure_prefix(self, values):
        """Egress to Garage is a toCIDR rule: it only means something if that
        prefix is outside the pod range."""
        import ipaddress
        import json
        import re
        (pod_cidr,) = values['ipam']['operator']['clusterPoolIPv4PodCIDRList']
        pods = ipaddress.ip_network(pod_cidr)
        tf = (REPO_ROOT / 'Infra/aws/variables.tf').read_text()
        prefixes = re.findall(r'default\s*=\s*"(\d+\.\d+\.\d+\.\d+/\d+)"', tf)
        assert prefixes, 'no CIDR default found in Infra/aws/variables.tf'
        example = json.loads(
            (REPO_ROOT / 'Infra/baremetal/infra-inventory.example.json').read_text())
        prefixes.append(example['garage_cidr'])
        for prefix in prefixes:
            assert not pods.overlaps(ipaddress.ip_network(prefix)), prefix

    def test_gui_is_only_exposed_through_the_auth_proxy(self, values):
        assert values['hubble']['ui']['ingress']['enabled'] is False
        docs = {(d['kind'], d['metadata']['name']): d
                for d in _docs(REPO_ROOT / 'gitops/apps/cilium-auth/cilium-ingress.yaml')}
        ingress = docs['Ingress', 'cilium-ui']
        assert ingress['spec']['rules'][0]['host'] == 'cilium.${DOMAIN}'
        assert ingress['metadata']['annotations'][
            'traefik.ingress.kubernetes.io/router.middlewares'] == (
            'kube-system-no-cache@kubernetescrd,kube-system-authentik@kubernetescrd')
        auth = docs['Middleware', 'authentik']['spec']['forwardAuth']
        assert auth['address'].endswith('/outpost.goauthentik.io/auth/traefik')
        # A cached page loops on redirected API calls instead of signing in.
        assert docs['Middleware', 'no-cache']['spec']['headers'][
            'customResponseHeaders'] == {'Cache-Control': 'no-cache'}
        # The backend stays the chart-managed Service: only the exposure is renamed.
        backend = ingress['spec']['rules'][0]['http']['paths'][0]['backend']['service']
        assert backend['name'] == 'hubble-ui'


# ---------------------------------------------------------------------------
# Host firewall (DESIGN.md F1-F13), tests TF1-TF10
# ---------------------------------------------------------------------------

def _host_policies():
    return [d for d in _all_policies() if 'nodeSelector' in d['spec']]


def _host(name):
    (doc,) = [d for d in _host_policies() if d['metadata']['name'] == name]
    return doc


class TestHostFirewall:
    @pytest.fixture
    def helmrelease(self):
        return yaml.safe_load(
            (REPO_ROOT / 'gitops/infrastructure/cilium/helmrelease.yaml').read_text())

    def test_tf1_enabled_without_devices(self, helmrelease):
        values = helmrelease['spec']['values']
        assert values['hostFirewall'] == {'enabled': True}
        assert 'devices' not in values, 'an interface name is per target (F2)'

    def test_tf2_host_policies_select_nodes_not_endpoints(self):
        names = {d['metadata']['name'] for d in _host_policies()}
        assert names == {'host-ingress', 'host-ingress-mail', 'host-ingress-meet'}
        for doc in _host_policies():
            assert doc['kind'] == 'CiliumClusterwideNetworkPolicy'
            assert 'endpointSelector' not in doc['spec']
            assert 'egress' not in doc['spec'], 'host egress is out of scope (F4)'

    def test_tf3_control_plane_never_open_to_world(self):
        sensitive = {'22', '6443', '10250', '2379', '2380', '4244'}
        for doc in _host_policies():
            for _, rule in _rules(doc):
                if {'world', 'all'} & set(rule.get('fromEntities', [])):
                    assert not sensitive & set(_ports(rule)), doc['metadata']['name']
        operator = [r for r in _host('host-ingress')['spec']['ingress'] if 'fromCIDR' in r]
        assert operator == [{'fromCIDR': ['${OPERATOR_CIDR}'], 'toPorts': operator[0]['toPorts']}]
        assert sorted(_ports(operator[0])) == ['22', '6443']
        for _, rule in _rules(_host('host-ingress')):
            if 'fromCIDR' not in rule:
                assert '22' not in _ports(rule), 'SSH opened outside the operator rule'

    def test_tf4_no_l7_rule_on_the_host(self):
        for doc in _host_policies():
            for _, rule in _rules(doc):
                for tp in rule.get('toPorts', []):
                    assert 'rules' not in tp, doc['metadata']['name']

    def test_tf5_nftables_accepts_everything_cilium_opens(self):
        """A flow passes only if both layers accept it: inclusion, not equality."""
        import sys
        sys.path.insert(0, str(REPO_ROOT / 'Tests'))
        from test_host_firewall import render, rules as nft_rules
        nft = nft_rules(render(operator_cidr='203.0.113.7/32', mail=True, meet=True))
        nft_text = '\n'.join(nft)
        for doc in _host_policies():
            for _, rule in _rules(doc):
                entities = set(rule.get('fromEntities', []))
                for tp in rule.get('toPorts', []):
                    for port in tp['ports']:
                        p, proto = port['port'], port['protocol']
                        if 'fromCIDR' in rule:
                            assert any(r.startswith('ip saddr 203.0.113.7/32') and p in r
                                       for r in nft), f'operator {p}'
                        elif 'world' in entities and proto == 'TCP':
                            assert any('tcp dport' in r and f' {p}' in r and 'saddr' not in r
                                       for r in nft), f'world tcp {p}'
                        elif 'world' in entities and proto == 'UDP':
                            assert f'udp dport {p} accept' in nft_text, f'world udp {p}'
                if 'icmps' in rule:
                    for name in ('echo-request', 'destination-unreachable',
                                 'time-exceeded', 'parameter-problem'):
                        assert name in nft_text, name

    def test_no_http_rule_while_the_host_firewall_is_on(self, helmrelease):
        """DESIGN.md deviation 9: an HTTP rule has Envoy, on the host, open the
        connection to the pod, and the host firewall takes the SYN-ACK for a
        new inbound flow. In enforce that flow is dropped."""
        if not helmrelease['spec']['values'].get('hostFirewall', {}).get('enabled'):
            pytest.skip('host firewall off')
        for policy in _all_policies():
            for _, rule in _rules(policy):
                for tp in rule.get('toPorts', []):
                    assert 'http' not in tp.get('rules', {}), policy['metadata']['name']

    def test_tf6_enforcement_is_committed(self, helmrelease):
        assert helmrelease['spec']['values']['policyAuditMode'] is False

    def test_tf7_mail_ports_only_in_the_stalwart_host_policy(self):
        mail = {'25', '465', '587', '143', '993'}
        for _, rule in _rules(_host('host-ingress')):
            assert not mail & set(_ports(rule))
        assert set(_ports(_host('host-ingress-mail')['spec']['ingress'][0])) == mail
        listed = yaml.safe_load((BASELINE / 'kustomization.yaml').read_text())['resources']
        assert 'stalwart' in listed, 'Stalwart is on by default'
        sub = yaml.safe_load((BASELINE / 'stalwart/kustomization.yaml').read_text())
        assert sub['resources'] == ['host-policy.yaml']

    def test_tf8_icmp_errors_and_dhcp_replies(self):
        ingress = _host('host-ingress')['spec']['ingress']
        types = {f['type'] for r in ingress for i in r.get('icmps', []) for f in i['fields']}
        assert {3, 8, 11, 12} <= types
        assert any(_ports(r) == ['68'] and r['toPorts'][0]['ports'][0]['protocol'] == 'UDP'
                   for r in ingress)

    def test_tf9_chart_bounded_to_the_minor(self, helmrelease):
        import re
        version = helmrelease['spec']['chart']['spec']['version']
        floor, ceiling = re.match(r">=(\d+\.\d+)\.\d+ <(\d+\.\d+)\.0$", version).groups()
        major, minor = map(int, floor.split('.'))
        assert ceiling == f'{major}.{minor + 1}', version

    def test_tf10_no_host_policy_outside_the_baseline(self):
        gitops = REPO_ROOT / 'gitops'
        for path in gitops.rglob('*.yaml'):
            if BASELINE in path.parents:
                continue
            for doc in yaml.safe_load_all(path.read_text()):
                if isinstance(doc, dict) and doc.get('kind') == 'CiliumClusterwideNetworkPolicy':
                    assert 'nodeSelector' not in doc.get('spec', {}), path

    def test_host_to_pods_is_allowed_for_the_kubelet(self):
        (doc,) = [d for d in _all_policies() if d['metadata']['name'] == 'allow-host-to-pods']
        assert doc['spec']['endpointSelector'] == {}
        assert doc['spec']['ingress'] == [{'fromEntities': ['host']}]
