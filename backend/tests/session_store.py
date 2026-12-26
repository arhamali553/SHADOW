"""Synthetic store for offline API and browser tests only."""
import re
from bson import ObjectId

def _match_query(doc: dict, query: dict) -> bool:
    for key, cond in (query or {}).items():
        if key == "$or":
            if not any(_match_query(doc, sub) for sub in cond):
                return False
            continue
        val = doc.get(key)
        if isinstance(cond, dict):
            for op, target in cond.items():
                if op == "$ne" and val == target:
                    return False
                if op == "$gt" and (val is None or not (val > target)):
                    return False
                if op == "$gte" and (val is None or not (val >= target)):
                    return False
                if op == "$lt" and (val is None or not (val < target)):
                    return False
                if op == "$lte" and (val is None or not (val <= target)):
                    return False
                if op == "$in" and val not in target:
                    return False
                if op == "$regex":
                    flags = re.IGNORECASE if "i" in cond.get("$options", "") else 0
                    if not re.search(target, str(val or ""), flags):
                        return False
        else:
            if val != cond:
                return False
    return True


class _InsertResult:
    def __init__(self, inserted_id):
        self.inserted_id = inserted_id


class _UpdateResult:
    def __init__(self, modified_count: int):
        self.modified_count = modified_count


class _DeleteResult:
    def __init__(self, deleted_count: int):
        self.deleted_count = deleted_count


class _InMemoryCursor:
    def __init__(self, docs: list[dict]):
        self._docs = docs

    def sort(self, key: str, direction: int = 1):
        self._docs.sort(
            key=lambda d: str(d.get(key) or ""),
            reverse=(direction < 0),
        )
        return self

    def skip(self, n: int):
        self._docs = self._docs[n:]
        return self

    def limit(self, n: int):
        self._docs = self._docs[:n]
        return self

    def __iter__(self):
        return iter(self._docs)


class _InMemoryCollection:
    def __init__(self):
        self.docs: list[dict] = []

    def create_index(self, *args, **kwargs):
        return "idx"

    def find_one(self, query: dict | None = None, projection: dict | None = None):
        for d in self.docs:
            if _match_query(d, query or {}):
                return self._project(dict(d), projection)
        return None

    def find(self, query: dict | None = None, projection: dict | None = None):
        matched = [
            self._project(dict(d), projection)
            for d in self.docs
            if _match_query(d, query or {})
        ]
        return _InMemoryCursor(matched)

    def _project(self, doc: dict, projection: dict | None) -> dict:
        if not projection:
            return doc
        if any(v == 0 for v in projection.values()):
            for k, v in projection.items():
                if v == 0:
                    doc.pop(k, None)
            return doc
        out = {}
        if projection.get("_id", 1) != 0 and "_id" in doc:
            out["_id"] = doc["_id"]
        for k, v in projection.items():
            if v and k in doc:
                out[k] = doc[k]
        return out

    def count_documents(self, query: dict | None = None) -> int:
        return sum(1 for d in self.docs if _match_query(d, query or {}))

    def insert_one(self, doc: dict):
        copy = dict(doc)
        if "_id" not in copy:
            copy["_id"] = ObjectId()
        self.docs.append(copy)
        return _InsertResult(copy["_id"])

    def update_one(self, query: dict, update: dict, upsert: bool = False):
        for d in self.docs:
            if _match_query(d, query):
                if "$set" in update:
                    d.update(update["$set"])
                return _UpdateResult(1)
        if upsert:
            new_doc = dict(query)
            if "$set" in update:
                new_doc.update(update["$set"])
            self.insert_one(new_doc)
            return _UpdateResult(1)
        return _UpdateResult(0)

    def update_many(self, query: dict, update: dict):
        count = 0
        for d in self.docs:
            if _match_query(d, query):
                if "$set" in update:
                    d.update(update["$set"])
                count += 1
        return _UpdateResult(count)

    def find_one_and_update(
        self, query: dict, update: dict, return_document: bool = False
    ):
        for d in self.docs:
            if _match_query(d, query):
                before = dict(d)
                if "$set" in update:
                    d.update(update["$set"])
                return dict(d) if return_document else before
        return None

    def delete_one(self, query: dict):
        for i, d in enumerate(self.docs):
            if _match_query(d, query):
                self.docs.pop(i)
                return _DeleteResult(1)
        return _DeleteResult(0)

    def aggregate(self, pipeline: list[dict]):
        docs = list(self.docs)
        for stage in pipeline or []:
            if "$match" in stage:
                docs = [d for d in docs if _match_query(d, stage["$match"])]
            elif "$group" in stage:
                spec = stage["$group"]
                group_key = spec.get("_id")
                buckets: dict = {}
                for d in docs:
                    k = d.get(group_key[1:]) if isinstance(group_key, str) and group_key.startswith("$") else group_key
                    if k not in buckets:
                        buckets[k] = {"_id": k, "count": 0}
                    buckets[k]["count"] += 1
                docs = list(buckets.values())
        return docs


class _InMemoryDBManager:
    def __init__(self):
        self._cols: dict[str, _InMemoryCollection] = {}
        self.connected = True

    def connect(self):
        self.connected = True

    def disconnect(self):
        self.connected = False

    def get_collection(self, name: str) -> _InMemoryCollection:
        if name not in self._cols:
            self._cols[name] = _InMemoryCollection()
        return self._cols[name]



    def __getitem__(self, name):
        return self.get_collection(name)
