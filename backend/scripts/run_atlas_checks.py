"""Retired entry point. SHADOW uses only the existing production Atlas database."""


def main():
    print("Atlas integration tests and test migrations are disabled.")
    print("For a read-only inventory, use backend/scripts/verify_atlas.py.")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
