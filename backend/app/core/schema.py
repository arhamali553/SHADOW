"""Index manifest for live CRUD queries. No implicit initialization on startup."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Spec:
    keys: tuple
    unique: bool = False
    ttl: bool = False

    def matches(self, info):
        return (tuple(info["key"].items()) == self.keys
                and bool(info.get("unique")) == self.unique
                and info.get("expireAfterSeconds") == (0 if self.ttl else None)
                and not any(info.get(k) for k in ("partialFilterExpression", "sparse", "hidden", "collation")))


def index(*fields, **options):
    return Spec(tuple((f.lstrip("-"), -1 if f.startswith("-") else 1) for f in fields), **options)


history = index("owner_id", "-created_at")
INDEXES = {
    "users": [index("email", unique=True), index("username", unique=True), index("-created_at")],
    "targets": [index("owner_id")],
    "assessments": [history],
    "findings": [index("assessment_id")],
    "review_results": [history],
    "reports": [history],
    "audit_logs": [index("-created_at")],
    "platform_settings": [index("key", unique=True)],
    "notifications": [index("user_id", "-created_at"), index("user_id", "is_read", "-created_at")],
    "notification_preferences": [index("user_id", unique=True)],
    "password_reset_tokens": [index("token_hash"), index("user_id", "used_at"), index("expires_at", ttl=True)],
    "ai_conversations": [index("owner_id", "-updated_at")],
    "ai_messages": [index("conversation_id", "created_at")],
    "vulnerabilities": [history],
    "vuln_evidence": [index("vulnerability_id", "-created_at")],
    "recon_results": [history],
    "assets": [history, index("owner_id", "asset_type", "-created_at")],
    "asset_relationships": [index("source_asset_id", "-created_at"), index("target_asset_id", "-created_at")],
    "auth_sessions": [index("expires_at", ttl=True)],
}
LEGACY = {"projects", "scans", "evidence", "scan_history", "report_files"}
EMBEDDED = {"dns_records", "ssl_certificates", "web_technologies"}


def plan(database, initialize=()):
    existing = set(database.list_collection_names())
    for name, specs in INDEXES.items():
        if name not in existing and name not in initialize:
            yield name, "defer", None
            continue
        actual = list(database[name].list_indexes()) if name in existing else []
        for spec in specs:
            same = [i for i in actual if tuple(i["key"].items()) == spec.keys]
            if any(spec.matches(i) for i in same):
                action = "keep"
            elif same:
                action = "conflict"
            else:
                action = "create"
            yield name, action, spec


def initialize_indexes(database, initialize=(), *, apply=False, allow_expiry=False):
    actions = list(plan(database, initialize))
    if apply:
        if any(op == "conflict" for _, op, _ in actions):
            raise ValueError("Conflicting existing index options")
        if not allow_expiry and any(op == "create" and spec.ttl for _, op, spec in actions):
            raise ValueError("TTL indexes require explicit approval for automatic expiration")
        for name, op, spec in actions:
            if op == "create":
                options = {"unique": True} if spec.unique else {}
                if spec.ttl:
                    options["expireAfterSeconds"] = 0
                database[name].create_index(list(spec.keys), **options)
    return actions
