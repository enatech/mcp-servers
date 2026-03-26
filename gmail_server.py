"""
Gmail MCP Server
Exposes tools to fetch important emails and filter out junk.
"""

import json
import os
import re
from pathlib import Path

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build
from mcp.server.fastmcp import FastMCP

# Gmail scopes — readonly is enough for filtering/reading
SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]

BASE_DIR = Path(__file__).parent
CREDENTIALS_FILE = BASE_DIR / "credentials.json"
TOKEN_FILE = BASE_DIR / "token.json"

# Junk sender patterns to filter out
JUNK_SENDER_PATTERNS = [
    r"no.?reply",
    r"donotreply",
    r"noreply",
    r"mailer-daemon",
    r"bounce",
    r"notifications?@",
    r"newsletter",
    r"unsubscribe",
    r"marketing",
    r"promo",
    r"offers?@",
    r"deals?@",
    r"digest@",
    r"updates?@",
]

# Gmail category labels that indicate junk/low priority
JUNK_LABELS = {
    "CATEGORY_PROMOTIONS",
    "CATEGORY_SOCIAL",
    "CATEGORY_UPDATES",
    "SPAM",
}


def get_gmail_service():
    """Authenticate and return a Gmail API service instance."""
    creds = None

    if TOKEN_FILE.exists():
        creds = Credentials.from_authorized_user_file(str(TOKEN_FILE), SCOPES)

    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            flow = InstalledAppFlow.from_client_secrets_file(
                str(CREDENTIALS_FILE), SCOPES
            )
            creds = flow.run_local_server(port=0)
        TOKEN_FILE.write_text(creds.to_json())

    return build("gmail", "v1", credentials=creds)


def is_junk_sender(sender: str) -> bool:
    """Return True if the sender looks like a junk/automated address."""
    sender_lower = sender.lower()
    return any(re.search(pat, sender_lower) for pat in JUNK_SENDER_PATTERNS)


def has_junk_label(label_ids: list[str]) -> bool:
    """Return True if the message carries any junk category label."""
    return bool(set(label_ids) & JUNK_LABELS)


def parse_header(headers: list[dict], name: str) -> str:
    """Extract a single header value by name."""
    for h in headers:
        if h["name"].lower() == name.lower():
            return h["value"]
    return ""


def summarize_message(msg: dict) -> dict:
    """Return a compact summary dict for a Gmail message resource."""
    headers = msg["payload"]["headers"]
    label_ids = msg.get("labelIds", [])
    return {
        "id": msg["id"],
        "from": parse_header(headers, "From"),
        "subject": parse_header(headers, "Subject"),
        "date": parse_header(headers, "Date"),
        "snippet": msg.get("snippet", ""),
        "labels": label_ids,
        "is_unread": "UNREAD" in label_ids,
        "is_important": "IMPORTANT" in label_ids,
    }


mcp = FastMCP("gmail")


@mcp.tool()
def get_important_emails(max_results: int = 20) -> str:
    """
    Fetch important emails from your inbox, skipping junk/promotional mail.

    Filters applied:
    - Excludes Gmail categories: Promotions, Social, Updates, Spam
    - Excludes automated senders (no-reply, newsletters, marketing, etc.)
    - Returns emails from your Primary inbox and Important folder only

    Args:
        max_results: Maximum number of emails to return (default 20, max 50)

    Returns:
        JSON list of email summaries with id, from, subject, date, snippet.
    """
    max_results = min(max_results, 50)
    service = get_gmail_service()

    # Query: inbox only, exclude junk categories
    query = "in:inbox -category:promotions -category:social -category:updates -in:spam"
    results = (
        service.users()
        .messages()
        .list(userId="me", q=query, maxResults=max_results * 2)
        .execute()
    )

    messages = results.get("messages", [])
    important = []

    for msg_ref in messages:
        if len(important) >= max_results:
            break

        msg = (
            service.users()
            .messages()
            .get(userId="me", id=msg_ref["id"], format="metadata",
                 metadataHeaders=["From", "Subject", "Date"])
            .execute()
        )

        label_ids = msg.get("labelIds", [])
        headers = msg["payload"]["headers"]
        sender = parse_header(headers, "From")

        # Skip junk labels or junk senders
        if has_junk_label(label_ids) or is_junk_sender(sender):
            continue

        important.append(summarize_message(msg))

    return json.dumps(important, indent=2)


@mcp.tool()
def search_emails(query: str, max_results: int = 10) -> str:
    """
    Search emails using Gmail search syntax.

    Supports standard Gmail operators:
      from:alice@example.com
      subject:invoice
      after:2024/01/01
      has:attachment
      is:unread

    Args:
        query: Gmail search query string
        max_results: Maximum results to return (default 10, max 50)

    Returns:
        JSON list of matching email summaries.
    """
    max_results = min(max_results, 50)
    service = get_gmail_service()

    results = (
        service.users()
        .messages()
        .list(userId="me", q=query, maxResults=max_results)
        .execute()
    )

    messages = results.get("messages", [])
    summaries = []

    for msg_ref in messages:
        msg = (
            service.users()
            .messages()
            .get(userId="me", id=msg_ref["id"], format="metadata",
                 metadataHeaders=["From", "Subject", "Date"])
            .execute()
        )
        summaries.append(summarize_message(msg))

    return json.dumps(summaries, indent=2)


@mcp.tool()
def get_email(message_id: str) -> str:
    """
    Fetch the full content of a specific email by its ID.

    Args:
        message_id: The Gmail message ID (from get_important_emails or search_emails)

    Returns:
        JSON with full email metadata and plain-text body.
    """
    service = get_gmail_service()

    msg = (
        service.users()
        .messages()
        .get(userId="me", id=message_id, format="full")
        .execute()
    )

    headers = msg["payload"]["headers"]
    body = _extract_body(msg["payload"])

    return json.dumps({
        "id": msg["id"],
        "from": parse_header(headers, "From"),
        "to": parse_header(headers, "To"),
        "subject": parse_header(headers, "Subject"),
        "date": parse_header(headers, "Date"),
        "labels": msg.get("labelIds", []),
        "body": body,
    }, indent=2)


@mcp.tool()
def list_labels() -> str:
    """
    List all Gmail labels in your account (inbox, custom, and system labels).

    Returns:
        JSON list of label names and IDs.
    """
    service = get_gmail_service()
    result = service.users().labels().list(userId="me").execute()
    labels = [
        {"id": lbl["id"], "name": lbl["name"]}
        for lbl in result.get("labels", [])
    ]
    return json.dumps(labels, indent=2)


def _extract_body(payload: dict) -> str:
    """Recursively extract plain-text body from a Gmail message payload."""
    import base64

    mime_type = payload.get("mimeType", "")

    if mime_type == "text/plain":
        data = payload.get("body", {}).get("data", "")
        if data:
            return base64.urlsafe_b64decode(data).decode("utf-8", errors="replace")

    for part in payload.get("parts", []):
        text = _extract_body(part)
        if text:
            return text

    return ""


if __name__ == "__main__":
    mcp.run()
