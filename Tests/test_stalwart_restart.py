"""The restart step of the stalwart-config Job (DESIGN.md deviation 12)."""
import json
from pathlib import Path

import pytest
import yaml

STALWART = Path(__file__).resolve().parent.parent / "gitops/apps-extra/stalwart"


def _docs(name):
    return [d for d in yaml.safe_load_all((STALWART / name).read_text()) if d]


def _one(kind, name):
    return next(d for d in _docs("restart.yaml")
                if d["kind"] == kind and d["metadata"]["name"] == name)


@pytest.fixture
def script():
    source = _one("ConfigMap", "stalwart-restart")["data"]["restart.py"]
    assert "${" not in source  # Flux postBuild would substitute it
    namespace = {"__name__": "restart"}
    exec(compile(source, "restart.py", "exec"), namespace)
    return namespace


class Api:
    """Stands in for call(): one pod, one ConfigMap."""

    def __init__(self, loaded, comes_back=True):
        self.loaded, self.uid, self.comes_back, self.deleted = loaded, "old", comes_back, 0

    def __call__(self, method, path, body=None):
        if "configmaps" in path:
            if method == "PATCH":
                self.loaded = body["data"]["revision"]
            return {"data": {"revision": self.loaded}}
        if method == "DELETE":
            self.deleted += 1
            if self.comes_back:
                self.uid = f"new-{self.deleted}"
        return {"metadata": {"uid": self.uid},
                "status": {"conditions": [{"type": "Ready", "status": "True"}]}}


def test_a_new_revision_restarts_once_then_never_again(script):
    script["call"] = api = Api(loaded="")
    assert script["main"]("8", pause=0) == 0
    assert (api.deleted, api.loaded) == (1, "8")
    # The Job Flux re-creates every day must not cut mail.
    assert script["main"]("8", pause=0) == 0
    assert api.deleted == 1
    assert script["main"]("9", pause=0) == 0
    assert api.deleted == 2


def test_the_old_pod_still_ready_is_not_a_restart(script):
    script["call"] = Api(loaded="8", comes_back=False)
    assert script["main"]("9", attempts=2, pause=0) == 1


def test_the_job_may_touch_one_pod_and_one_configmap_only():
    rules = _one("Role", "stalwart-config")["rules"]
    assert [(r["resources"], r["resourceNames"], r["verbs"]) for r in rules] == [
        (["pods"], ["stalwart-0"], ["get", "delete"]),
        (["configmaps"], ["stalwart-loaded-revision"], ["get", "patch"]),
    ]


def test_flux_never_resets_the_recorded_revision():
    state = _one("ConfigMap", "stalwart-loaded-revision")
    assert state["metadata"]["annotations"]["kustomize.toolkit.fluxcd.io/ssa"] == "IfNotPresent"


def test_the_restart_runs_last_and_alone_holds_the_token():
    spec = _docs("provision-config-job.yaml")[0]["spec"]["template"]["spec"]
    assert [c["name"] for c in spec["initContainers"]] == ["render", "apply"]
    assert [c["name"] for c in spec["containers"]] == ["restart"]
    assert spec["automountServiceAccountToken"] is False
    for container in spec["initContainers"]:
        assert "api-access" not in [m["name"] for m in container["volumeMounts"]]


def test_the_job_may_reach_the_kubernetes_api():
    policy = next(d for d in _docs("networkpolicy.yaml") if d["metadata"]["name"] == "config-job")
    assert any("kube-apiserver" in rule.get("toEntities", []) for rule in policy["spec"]["egress"])


def test_the_plan_speaks_the_schema_of_v1(tmp_path, monkeypatch, capsys):
    """v1 refuses the v0.16 names, and the whole Job with them (DESIGN.md M8)."""
    for name in ("DKIM_PRIVATE_KEY", "tls.crt", "tls.key"):
        (tmp_path / name).write_text("x")
    source = _docs("apply-plan-configmap.yaml")[0]["data"]["render_plan.py"]
    source = source.replace("/secrets/app/", f"{tmp_path}/").replace("/secrets/tls/", f"{tmp_path}/")
    monkeypatch.setenv("DOMAIN", "example.com")
    exec(compile(source, "render_plan.py", "exec"), {"__name__": "__main__"})
    plan = capsys.readouterr().out
    for old in ("tlsImplicit", "isEnabled", "requireScopes", "useXForwarded", "autoUpdateFrequency"):
        assert old not in plan
    oidc = next(op["value"]["oidc0"] for op in map(json.loads, plan.splitlines()) if op["object"] == "Directory")
    assert oidc["acceptedAudiences"] == {"stalwart": True}
    assert not oidc.get("skipAudienceValidation")
