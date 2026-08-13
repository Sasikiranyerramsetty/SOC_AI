"""Load Knowledge Base JSON documents into MongoDB Atlas.

Run with: python scripts/load_knowledge_base.py
"""

import json
import logging
import os
import time
from pathlib import Path
from typing import Any, Optional

from dotenv import load_dotenv
from pymongo import ASCENDING, MongoClient
from pymongo.collection import Collection
from pymongo.errors import (
    ConnectionFailure,
    DuplicateKeyError,
    PyMongoError,
    ServerSelectionTimeoutError,
)

# ----------------------------------------------------------------------------
# Logging configuration
# ----------------------------------------------------------------------------
logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger("load_knowledge_base")

# Resolve knowledge_base/ and .env relative to this file so the script works
# no matter what directory it is invoked from.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
KNOWLEDGE_BASE_DIR = PROJECT_ROOT / "knowledge_base"
ENV_FILE = PROJECT_ROOT / ".env"


class ValidationError(Exception):
    """Raised when a Knowledge Base document fails required-field validation."""


def load_configuration() -> dict[str, str]:
    """Load MongoDB configuration from the .env file.

    Returns:
        A dict with keys: mongodb_uri, database_name, collection_name.

    Raises:
        ValueError: If MONGODB_URI is missing from the environment.
    """
    load_dotenv(dotenv_path=ENV_FILE)

    mongodb_uri = os.getenv("MONGODB_URI")
    if not mongodb_uri:
        raise ValueError("MONGODB_URI is not set in the .env file")

    return {
        "mongodb_uri": mongodb_uri,
        "database_name": os.getenv("DATABASE_NAME", "SOC_AI"),
        "collection_name": os.getenv("KNOWLEDGE_BASE_COLLECTION", "knowledge_base"),
    }


def connect_to_mongodb(mongodb_uri: str) -> MongoClient:
    """Connect to MongoDB Atlas and verify connectivity with a ping.

    Args:
        mongodb_uri: The MongoDB connection string.

    Returns:
        A connected MongoClient instance.

    Raises:
        ConnectionFailure: If the server cannot be reached.
        ServerSelectionTimeoutError: If no server responds within the timeout.
    """
    client: MongoClient = MongoClient(mongodb_uri, serverSelectionTimeoutMS=10000)
    # The ping is what actually surfaces auth/network errors here, rather
    # than failing later on the first real read/write operation.
    client.admin.command("ping")
    return client


def ensure_unique_index(collection: Collection) -> None:
    """Create a unique index on rule_metadata.rule_id if it does not already exist.

    Args:
        collection: The target MongoDB collection.
    """
    index_name = "rule_metadata.rule_id_1"
    if index_name in collection.index_information():
        return
    collection.create_index(
        [("rule_metadata.rule_id", ASCENDING)],
        unique=True,
        name=index_name,
    )
    logger.info("Created unique index on rule_metadata.rule_id")


def validate_document(data: dict[str, Any]) -> str:
    """Validate a parsed Knowledge Base document against the required schema.

    Args:
        data: The parsed JSON document.

    Returns:
        The document's rule_id.

    Raises:
        ValidationError: If a required field is missing or malformed.
    """
    if not isinstance(data, dict):
        raise ValidationError("top-level JSON content is not an object")

    rule_metadata = data.get("rule_metadata")
    if not isinstance(rule_metadata, dict):
        raise ValidationError("missing 'rule_metadata' section")

    rule_id = rule_metadata.get("rule_id")
    if not rule_id or not isinstance(rule_id, str):
        raise ValidationError("missing 'rule_metadata.rule_id'")

    rule_name = rule_metadata.get("rule_name")
    if not rule_name or not isinstance(rule_name, str):
        raise ValidationError("missing 'rule_metadata.rule_name'")

    return rule_id


def upsert_document(collection: Collection, data: dict[str, Any], rule_id: str) -> str:
    """Upsert a single rule document keyed on rule_metadata.rule_id.

    Args:
        collection: The target MongoDB collection.
        data: The document to upsert.
        rule_id: The unique identifier used to match an existing document.

    Returns:
        "inserted" if a new document was created, "updated" otherwise.
    """
    result = collection.update_one(
        {"rule_metadata.rule_id": rule_id},
        {"$set": data},
        upsert=True,
    )
    return "inserted" if result.upserted_id is not None else "updated"


def process_file(file_path: Path, collection: Collection) -> str:
    """Validate, parse, and upsert a single Knowledge Base JSON file.

    Any failure at any stage (read, parse, validate, write) is logged and
    reported back as an outcome instead of raising, so the caller can keep
    processing the remaining files.

    Args:
        file_path: Path to the JSON file being processed.
        collection: The target MongoDB collection.

    Returns:
        One of "inserted", "updated", "skipped", or "failed".
    """
    logger.info("Loading %s ...", file_path.name)

    # Step 1: read and parse. I/O or JSON errors mean this file is skipped.
    try:
        raw_text = file_path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except OSError as exc:
        logger.warning("Skipped (%s): could not read file - %s", file_path.name, exc)
        return "skipped"
    except json.JSONDecodeError as exc:
        logger.warning("Skipped (%s): invalid JSON - %s", file_path.name, exc)
        return "skipped"

    # Step 2: validate required fields before touching the database.
    try:
        rule_id = validate_document(data)
    except ValidationError as exc:
        logger.warning("Skipped (%s): %s", file_path.name, exc)
        return "skipped"

    # Step 3: upsert into MongoDB.
    try:
        outcome = upsert_document(collection, data, rule_id)
        logger.info("Inserted" if outcome == "inserted" else "Updated")
        return outcome
    except DuplicateKeyError as exc:
        logger.error("Failed (%s): duplicate rule_id conflict - %s", file_path.name, exc)
        return "failed"
    except PyMongoError as exc:
        logger.error("Failed (%s): MongoDB error - %s", file_path.name, exc)
        return "failed"
    except Exception as exc:  # noqa: BLE001 - one bad file must never abort the run
        logger.error("Failed (%s): unexpected error - %s", file_path.name, exc)
        return "failed"


def print_summary(
    stats: dict[str, int],
    database_name: str,
    collection_name: str,
    total_documents: Optional[int],
    elapsed_seconds: float,
) -> None:
    """Print the final loading summary in the requested format."""
    print("================================================")
    print("Knowledge Base Loading Complete")
    print("================================================")
    print(f"Files Found: {stats['total']}")
    print(f"Inserted: {stats['inserted']}")
    print(f"Updated: {stats['updated']}")
    print(f"Skipped: {stats['skipped']}")
    print(f"Failed: {stats['failed']}")
    print("================================================")
    print(f"Database: {database_name}")
    print(f"Collection: {collection_name}")
    print(f"Total Documents: {total_documents if total_documents is not None else 'unknown'}")
    print(f"Execution Time: {elapsed_seconds:.2f} seconds")
    print("================================================")


def main() -> int:
    """Entry point: load every Knowledge Base JSON file into MongoDB Atlas."""
    start_time = time.monotonic()
    logger.info("Connecting to MongoDB Atlas...")

    try:
        config = load_configuration()
    except ValueError as exc:
        logger.error("Configuration error: %s", exc)
        return 1

    try:
        client = connect_to_mongodb(config["mongodb_uri"])
    except (ConnectionFailure, ServerSelectionTimeoutError) as exc:
        logger.error("Failed to connect to MongoDB: %s", exc)
        return 1
    except PyMongoError as exc:
        logger.error("Unexpected MongoDB error during connection: %s", exc)
        return 1

    stats = {"total": 0, "inserted": 0, "updated": 0, "skipped": 0, "failed": 0}

    try:
        collection = client[config["database_name"]][config["collection_name"]]

        try:
            ensure_unique_index(collection)
        except PyMongoError as exc:
            logger.error("Could not create unique index: %s", exc)

        if not KNOWLEDGE_BASE_DIR.is_dir():
            logger.error("Knowledge base directory not found: %s", KNOWLEDGE_BASE_DIR)
            return 1

        json_files = sorted(KNOWLEDGE_BASE_DIR.glob("*.json"))
        stats["total"] = len(json_files)
        logger.info("Found %d Knowledge Base files.", len(json_files))

        for file_path in json_files:
            outcome = process_file(file_path, collection)
            stats[outcome] += 1

        try:
            total_documents = collection.count_documents({})
        except PyMongoError as exc:
            logger.error("Could not count documents in collection: %s", exc)
            total_documents = None

        elapsed_seconds = time.monotonic() - start_time
        print_summary(
            stats=stats,
            database_name=config["database_name"],
            collection_name=config["collection_name"],
            total_documents=total_documents,
            elapsed_seconds=elapsed_seconds,
        )

        return 0 if stats["failed"] == 0 else 1
    finally:
        client.close()
        logger.info("MongoDB connection closed.")


if __name__ == "__main__":
    raise SystemExit(main())
