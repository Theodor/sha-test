from __future__ import annotations

from aij.catalog.k8s import extract_k8s_refs


def test_pod_image_localhost_creates_edge() -> None:
    doc = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "opencode"},
        "spec": {
            "containers": [{"name": "opencode", "image": "localhost/opencode"}],
        },
    }
    assert extract_k8s_refs(doc) == ["image_opencode"]


def test_remote_image_creates_no_edge() -> None:
    doc = {
        "spec": {
            "containers": [
                {"name": "zk", "image": "docker.io/zookeeper:3.9"},
            ],
        },
    }
    assert extract_k8s_refs(doc) == []


def test_image_with_tag_strips_tag() -> None:
    doc = {"spec": {"containers": [{"image": "localhost/llvm:18"}]}}
    assert extract_k8s_refs(doc) == ["image_llvm"]


def test_configmap_and_pvc_volume_refs() -> None:
    doc = {
        "spec": {
            "volumes": [
                {"name": "cfg", "configMap": {"name": "app-configs"}},
                {
                    "name": "data",
                    "persistentVolumeClaim": {"claimName": "app-data"},
                },
            ],
        },
    }
    assert extract_k8s_refs(doc) == [
        "configmap_app-configs",
        "pvc_app-data",
    ]


def test_secret_volume_ref() -> None:
    doc = {
        "spec": {
            "volumes": [{"name": "tls", "secret": {"secretName": "tls-cert"}}],
        },
    }
    assert extract_k8s_refs(doc) == ["secret_tls-cert"]


def test_env_value_from_refs() -> None:
    doc = {
        "spec": {
            "containers": [
                {
                    "env": [
                        {
                            "name": "API_KEY",
                            "valueFrom": {
                                "configMapKeyRef": {"name": "app-config", "key": "key"},
                            },
                        },
                        {
                            "name": "TOKEN",
                            "valueFrom": {
                                "secretKeyRef": {"name": "app-secret", "key": "token"},
                            },
                        },
                    ],
                }
            ]
        }
    }
    assert extract_k8s_refs(doc) == ["configmap_app-config", "secret_app-secret"]


def test_env_from_refs() -> None:
    doc = {
        "spec": {
            "containers": [
                {
                    "envFrom": [
                        {"configMapRef": {"name": "env-cm"}},
                        {"secretRef": {"name": "env-secret"}},
                    ],
                }
            ]
        }
    }
    assert extract_k8s_refs(doc) == ["configmap_env-cm", "secret_env-secret"]


def test_deployment_template_containers() -> None:
    doc = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "api"},
        "spec": {
            "template": {
                "spec": {
                    "containers": [{"image": "localhost/api"}],
                    "volumes": [
                        {"configMap": {"name": "api-config"}},
                    ],
                },
            },
        },
    }
    assert extract_k8s_refs(doc) == ["image_api", "configmap_api-config"]


def test_init_containers_refs() -> None:
    doc = {
        "spec": {
            "initContainers": [{"image": "localhost/init-helper"}],
            "containers": [{"image": "localhost/app"}],
        }
    }
    assert extract_k8s_refs(doc) == ["image_app", "image_init-helper"]


def test_duplicate_refs_are_deduped() -> None:
    doc = {
        "spec": {
            "containers": [
                {"image": "localhost/shared"},
                {"image": "localhost/shared"},
            ],
            "volumes": [
                {"configMap": {"name": "cfg"}},
                {"configMap": {"name": "cfg"}},
            ],
        }
    }
    assert extract_k8s_refs(doc) == ["image_shared", "configmap_cfg"]


def test_no_spec_returns_empty() -> None:
    assert extract_k8s_refs({"metadata": {"name": "x"}}) == []


def test_non_mapping_spec_returns_empty() -> None:
    assert extract_k8s_refs({"spec": "not a mapping"}) == []
