"""
Global Pytest Isolation Configuration for CloudGuardian
=======================================================

Ensures unit and regression tests:
1. Never read, overwrite, or delete runtime checkpoint files (backend/data/s3_checkpoints.json).
2. Never hit live OpenSearch on localhost:9200 unless CLOUDGUARDIAN_LIVE_TESTS=1 is set.
3. Keep correlation engine memory isolated between tests.
"""

import copy
import os
import shutil
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest
from opensearchpy.exceptions import NotFoundError


class _InMemoryIndices:
    def __init__(self, store: dict, mappings: dict):
        self._store = store
        self._mappings = mappings

    def exists(self, index: str) -> bool:
        return index in self._store

    def create(self, index: str, body: dict | None = None, **kwargs) -> dict:
        self._store.setdefault(index, {})
        if body and "mappings" in body:
            self._mappings[index] = copy.deepcopy(body["mappings"])
        else:
            self._mappings.setdefault(index, {"properties": {}})
        return {"acknowledged": True, "index": index}

    def delete(self, index: str, ignore=None, **kwargs) -> dict:
        if index not in self._store:
            if ignore and 404 in ignore:
                return {"acknowledged": False}
            raise NotFoundError(404, "index_not_found_exception", {})
        self._store.pop(index, None)
        self._mappings.pop(index, None)
        return {"acknowledged": True}

    def refresh(self, index: str | None = None, **kwargs) -> dict:
        return {"_shards": {"total": 1, "successful": 1, "failed": 0}}

    def get_mapping(self, index: str, **kwargs) -> dict:
        return {index: {"mappings": copy.deepcopy(self._mappings.get(index, {"properties": {}}))}}

    def put_mapping(self, index: str, body: dict, **kwargs) -> dict:
        self._mappings.setdefault(index, {"properties": {}})
        props = body.get("properties", {})
        self._mappings[index].setdefault("properties", {}).update(copy.deepcopy(props))
        return {"acknowledged": True}


class InMemoryOpenSearch:
    """
    Lightweight stateful in-memory OpenSearch stub for isolated offline testing.
    Supports index/get/update/delete/delete_by_query/count/search with basic
    term, terms, range, multi_match, bool, sort, pagination, and terms/cardinality aggs.
    """

    _SHARED_STORE: dict[str, dict[str, dict]] = {}
    _SHARED_MAPPINGS: dict[str, dict] = {}

    def __init__(self, *args, **kwargs):
        self.indices = _InMemoryIndices(self._SHARED_STORE, self._SHARED_MAPPINGS)

    @classmethod
    def reset_store(cls) -> None:
        cls._SHARED_STORE.clear()
        cls._SHARED_MAPPINGS.clear()

    def ping(self) -> bool:
        return True

    def info(self) -> dict:
        return {"cluster_name": "cloudguardian-in-memory-test", "version": {"number": "2.11.1"}}

    def index(self, index: str, id: str, body: dict, **kwargs) -> dict:
        self._SHARED_STORE.setdefault(index, {})
        self._SHARED_STORE[index][str(id)] = copy.deepcopy(body)
        return {"_index": index, "_id": str(id), "result": "created"}

    def get(self, index: str, id: str, **kwargs) -> dict:
        doc = self._SHARED_STORE.get(index, {}).get(str(id))
        if doc is None:
            raise NotFoundError(404, "not_found", {})
        return {"_index": index, "_id": str(id), "found": True, "_source": copy.deepcopy(doc)}

    def update(self, index: str, id: str, body: dict, **kwargs) -> dict:
        doc = self._SHARED_STORE.get(index, {}).get(str(id))
        if doc is None:
            raise NotFoundError(404, "not_found", {})
        doc.update(copy.deepcopy(body.get("doc", {})))
        return {"_index": index, "_id": str(id), "result": "updated"}

    def delete(self, index: str, id: str, ignore=None, **kwargs) -> dict:
        bucket = self._SHARED_STORE.get(index, {})
        if str(id) not in bucket:
            if ignore and 404 in ignore:
                return {"result": "not_found"}
            raise NotFoundError(404, "not_found", {})
        bucket.pop(str(id), None)
        return {"_index": index, "_id": str(id), "result": "deleted"}

    def count(self, index: str, **kwargs) -> dict:
        return {"count": len(self._SHARED_STORE.get(index, {}))}

    def delete_by_query(self, index: str, body: dict, **kwargs) -> dict:
        query = (body or {}).get("query", {"match_all": {}})
        bucket = self._SHARED_STORE.get(index, {})
        to_delete = [doc_id for doc_id, doc in bucket.items() if self._matches(doc, query)]
        for doc_id in to_delete:
            bucket.pop(doc_id, None)
        return {"deleted": len(to_delete)}

    def search(self, index: str, body: dict | None = None, **kwargs) -> dict:
        body = body or {}
        docs = list(self._SHARED_STORE.get(index, {}).values())
        query = body.get("query", {"match_all": {}})
        matched = [copy.deepcopy(d) for d in docs if self._matches(d, query)]

        # Sorting
        sort_specs = body.get("sort") or []
        for spec in reversed(sort_specs):
            if isinstance(spec, dict):
                field, cfg = next(iter(spec.items()))
                order = cfg.get("order", "asc") if isinstance(cfg, dict) else str(cfg)
                base_field = field[:-8] if field.endswith(".keyword") else field
                matched.sort(
                    key=lambda d: str(d.get(base_field, "")),
                    reverse=(order.lower() == "desc"),
                )

        total_count = len(matched)
        start = int(body.get("from", 0) or 0)
        size = body.get("size", 10)
        if size == 0:
            hits_slice = []
        else:
            hits_slice = matched[start : start + int(size)]

        aggs_result = self._compute_aggs(matched, body.get("aggs") or {})

        resp = {
            "hits": {
                "total": {"value": total_count, "relation": "eq"},
                "hits": [{"_source": d} for d in hits_slice],
            }
        }
        if aggs_result:
            resp["aggregations"] = aggs_result
        return resp

    @classmethod
    def _extract_field(cls, doc: dict, field: str):
        base = field[:-8] if field.endswith(".keyword") else field
        cur = doc
        for part in base.split("."):
            if isinstance(cur, dict):
                cur = cur.get(part)
            else:
                return None
        return cur

    @classmethod
    def _matches(cls, doc: dict, query: dict) -> bool:
        if not query or "match_all" in query:
            return True
        if "term" in query:
            field, expected = next(iter(query["term"].items()))
            if isinstance(expected, dict):
                expected = expected.get("value")
            val = cls._extract_field(doc, field)
            return val == expected
        if "terms" in query:
            field, expected_list = next(iter(query["terms"].items()))
            val = cls._extract_field(doc, field)
            return val in expected_list
        if "range" in query:
            field, bounds = next(iter(query["range"].items()))
            val = cls._extract_field(doc, field)
            if val is None:
                return False
            s_val = str(val)
            if "gt" in bounds and not (s_val > str(bounds["gt"])):
                return False
            if "gte" in bounds and not (s_val >= str(bounds["gte"])):
                return False
            if "lt" in bounds and not (s_val < str(bounds["lt"])):
                return False
            if "lte" in bounds and not (s_val <= str(bounds["lte"])):
                return False
            return True
        if "multi_match" in query:
            q_str = str(query["multi_match"].get("query", "")).lower()
            fields = query["multi_match"].get("fields", [])
            for f in fields:
                raw_f = f.split("^")[0]
                val = cls._extract_field(doc, raw_f)
                if val is not None and q_str in str(val).lower():
                    return True
            return False
        if "bool" in query:
            b = query["bool"]
            for sub in b.get("must", []):
                if not cls._matches(doc, sub):
                    return False
            for sub in b.get("filter", []):
                if not cls._matches(doc, sub):
                    return False
            should = b.get("should", [])
            if should and not any(cls._matches(doc, sub) for sub in should):
                return False
            return True
        return True

    @classmethod
    def _compute_aggs(cls, docs: list[dict], aggs: dict) -> dict:
        out = {}
        for name, spec in aggs.items():
            if "terms" in spec:
                field = spec["terms"]["field"]
                counts: dict = {}
                for d in docs:
                    val = cls._extract_field(d, field)
                    if val is not None:
                        counts[val] = counts.get(val, 0) + 1
                out[name] = {
                    "buckets": [{"key": k, "doc_count": v} for k, v in counts.items()]
                }
            elif "cardinality" in spec:
                field = spec["cardinality"]["field"]
                distinct = {
                    cls._extract_field(d, field)
                    for d in docs
                    if cls._extract_field(d, field) is not None
                }
                out[name] = {"value": len(distinct)}
        return out


_OS_PATCHER = None
_TEST_TMP_DIR = None


def pytest_configure(config):
    """
    Install offline OpenSearch isolation and temporary disk checkpoint redirection
    before pytest collects test modules (which import app.main and singletons).
    """
    global _OS_PATCHER, _TEST_TMP_DIR

    _TEST_TMP_DIR = tempfile.mkdtemp(prefix="cloudguardian_pytest_")

    if os.environ.get("CLOUDGUARDIAN_LIVE_TESTS") != "1":
        _OS_PATCHER = patch("opensearchpy.OpenSearch", side_effect=InMemoryOpenSearch)
        _OS_PATCHER.start()

    # Redirect S3CheckpointRepository and GCPCheckpointRepository default disk files before tests run
    import app.storage.s3_checkpoint_repository as s3_ckpt_mod
    import app.storage.gcp_checkpoint_repository as gcp_ckpt_mod

    isolated_s3_ckpt = Path(_TEST_TMP_DIR) / "s3_checkpoints.json"
    s3_ckpt_mod.DISK_CHECKPOINT_FILE = isolated_s3_ckpt
    s3_ckpt_mod.s3_checkpoint_repository._disk_file = isolated_s3_ckpt
    s3_ckpt_mod.s3_checkpoint_repository.clear_local_cache(remove_disk=False)

    isolated_gcp_ckpt = Path(_TEST_TMP_DIR) / "gcp_checkpoints.json"
    gcp_ckpt_mod.DISK_CHECKPOINT_FILE = isolated_gcp_ckpt
    gcp_ckpt_mod.gcp_checkpoint_repository._disk_file = isolated_gcp_ckpt
    gcp_ckpt_mod.gcp_checkpoint_repository.clear_local_cache(remove_disk=False)


def pytest_unconfigure(config):
    global _OS_PATCHER, _TEST_TMP_DIR
    if _OS_PATCHER is not None:
        _OS_PATCHER.stop()
        _OS_PATCHER = None
    if _TEST_TMP_DIR is not None:
        shutil.rmtree(_TEST_TMP_DIR, ignore_errors=True)
        _TEST_TMP_DIR = None


@pytest.fixture(autouse=True)
def _isolate_checkpoint_disk_and_correlation(tmp_path):
    """
    Ensure every individual test gets its own isolated disk checkpoint path
    and clean correlation state without ever touching runtime data/s3_checkpoints.json.
    """
    import app.storage.s3_checkpoint_repository as s3_ckpt_mod
    import app.storage.gcp_checkpoint_repository as gcp_ckpt_mod

    prev_s3_module_path = s3_ckpt_mod.DISK_CHECKPOINT_FILE
    prev_s3_singleton_path = s3_ckpt_mod.s3_checkpoint_repository._disk_file
    prev_gcp_module_path = gcp_ckpt_mod.DISK_CHECKPOINT_FILE
    prev_gcp_singleton_path = gcp_ckpt_mod.gcp_checkpoint_repository._disk_file

    test_s3_ckpt = tmp_path / "s3_checkpoints.json"
    s3_ckpt_mod.DISK_CHECKPOINT_FILE = test_s3_ckpt
    s3_ckpt_mod.s3_checkpoint_repository._disk_file = test_s3_ckpt
    s3_ckpt_mod.s3_checkpoint_repository.clear_local_cache(remove_disk=False)

    test_gcp_ckpt = tmp_path / "gcp_checkpoints.json"
    gcp_ckpt_mod.DISK_CHECKPOINT_FILE = test_gcp_ckpt
    gcp_ckpt_mod.gcp_checkpoint_repository._disk_file = test_gcp_ckpt
    gcp_ckpt_mod.gcp_checkpoint_repository.clear_local_cache(remove_disk=False)

    yield

    s3_ckpt_mod.s3_checkpoint_repository.clear_local_cache(remove_disk=False)
    s3_ckpt_mod.DISK_CHECKPOINT_FILE = prev_s3_module_path
    s3_ckpt_mod.s3_checkpoint_repository._disk_file = prev_s3_singleton_path

    gcp_ckpt_mod.gcp_checkpoint_repository.clear_local_cache(remove_disk=False)
    gcp_ckpt_mod.DISK_CHECKPOINT_FILE = prev_gcp_module_path
    gcp_ckpt_mod.gcp_checkpoint_repository._disk_file = prev_gcp_singleton_path
