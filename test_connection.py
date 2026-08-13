"""Manual MongoDB smoke check (not executed during pytest collection)."""

from app.config.database import database_manager


def main() -> int:
    print("Connecting to MongoDB...")
    try:
        database_manager.ping()
        print("Connected successfully!")
        return 0
    except Exception as exc:
        print(f"Connection failed: {exc}")
        return 1
    finally:
        database_manager.close()


if __name__ == "__main__":
    raise SystemExit(main())
