

import base64
from pathlib import Path

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError


# =========================================================
# AURELIA — GMAIL INTELLIGENCE CONNECTOR
# =========================================================

BASE_DIR = Path(__file__).resolve().parent.parent

CREDENTIALS_FILE = (
    BASE_DIR / "credentials" / "credentials.json"
)

TOKEN_FILE = (
    BASE_DIR / "credentials" / "token.json"
)

SCOPES = [
    "https://www.googleapis.com/auth/gmail.readonly"
]


# =========================================================
# GMAIL AUTHENTICATION
# =========================================================

def authenticate_gmail():

    credentials = None

    if TOKEN_FILE.exists():

        credentials = Credentials.from_authorized_user_file(
            str(TOKEN_FILE),
            SCOPES
        )

    if (
        credentials
        and credentials.expired
        and credentials.refresh_token
    ):

        credentials.refresh(Request())

    if not credentials or not credentials.valid:

        if not CREDENTIALS_FILE.exists():

            raise FileNotFoundError(
                "Google OAuth credentials.json was not found "
                "inside the credentials folder."
            )

        flow = InstalledAppFlow.from_client_secrets_file(
            str(CREDENTIALS_FILE),
            SCOPES
        )

        credentials = flow.run_local_server(
            port=0,
            prompt="consent"
        )

    TOKEN_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    TOKEN_FILE.write_text(
        credentials.to_json(),
        encoding="utf-8"
    )

    service = build(
        "gmail",
        "v1",
        credentials=credentials,
        cache_discovery=False
    )

    return service


# =========================================================
# GMAIL PROFILE
# =========================================================

def get_gmail_profile(service):

    return service.users().getProfile(
        userId="me"
    ).execute()


# =========================================================
# GMAIL HISTORY ID — MONITORING BASELINE
# =========================================================

def get_gmail_history_id(service):

    profile = get_gmail_profile(service)

    history_id = profile.get("historyId")

    if not history_id:

        raise RuntimeError(
            "Could not retrieve Gmail history ID."
        )

    return str(history_id)


# =========================================================
# FETCH EMAIL LIST
# =========================================================

def get_emails(
    service,
    max_results=20,
    query="in:inbox"
):

    response = service.users().messages().list(
        userId="me",
        maxResults=max_results,
        q=query
    ).execute()

    messages = response.get("messages", [])

    email_list = []

    for message in messages:

        try:

            details = service.users().messages().get(
                userId="me",
                id=message["id"],
                format="metadata",
                metadataHeaders=[
                    "From",
                    "Subject",
                    "Date"
                ]
            ).execute()

            payload = details.get("payload", {})

            headers = payload.get("headers", [])

            header_data = {
                item["name"].lower(): item["value"]
                for item in headers
            }

            email_list.append({

                "id": details.get("id"),

                "thread_id": details.get("threadId"),

                "sender": header_data.get(
                    "from",
                    "Unknown"
                ),

                "subject": header_data.get(
                    "subject",
                    "(No Subject)"
                ),

                "date": header_data.get(
                    "date",
                    "Unknown"
                ),

                "snippet": details.get(
                    "snippet",
                    ""
                )

            })

        except Exception as error:

            print(
                f"Could not retrieve email "
                f"{message['id']}: {error}"
            )

    return email_list


# =========================================================
# EXTRACT EMAIL BODY
# =========================================================

def extract_email_body(payload):

    body_text = []

    def process_parts(part):

        mime_type = part.get("mimeType", "")

        body_data = (
            part.get("body", {}).get("data")
        )

        if mime_type == "text/plain" and body_data:

            decoded = base64.urlsafe_b64decode(
                body_data + "=" * (-len(body_data) % 4)
            )

            body_text.append(
                decoded.decode(
                    "utf-8",
                    errors="replace"
                )
            )

        for child in part.get("parts", []):

            process_parts(child)

    process_parts(payload)

    return "\n".join(body_text).strip()


# =========================================================
# FETCH COMPLETE EMAIL DETAILS
# =========================================================

def get_email_details(service, message_id):

    message = service.users().messages().get(
        userId="me",
        id=message_id,
        format="full"
    ).execute()

    payload = message.get("payload", {})

    headers = payload.get("headers", [])

    header_data = {
        item["name"].lower(): item["value"]
        for item in headers
    }

    email_body = extract_email_body(payload)

    return {

        "id": message.get("id"),

        "thread_id": message.get("threadId"),

        "sender": header_data.get(
            "from",
            "Unknown"
        ),

        "recipient": header_data.get(
            "to",
            "Unknown"
        ),

        "subject": header_data.get(
            "subject",
            "(No Subject)"
        ),

        "date": header_data.get(
            "date",
            "Unknown"
        ),

        "snippet": message.get(
            "snippet",
            ""
        ),

        "body": email_body

    }


# =========================================================
# GMAIL MONITORING — NEW MESSAGE DETECTION
# =========================================================


# =========================================================
# GMAIL MONITORING — NEW MESSAGE DETECTION
# =========================================================

def get_new_inbox_messages(
    service,
    start_history_id
):

    email_ids = set()

    # ---------------------------------------------
    # FETCH GMAIL HISTORY
    # ---------------------------------------------

    response = service.users().history().list(
        userId="me",
        startHistoryId=str(start_history_id),
        historyTypes=["messageAdded"],
        labelId="INBOX"
    ).execute()

    latest_history_id = response.get(
        "historyId",
        start_history_id
    )

    # ---------------------------------------------
    # PROCESS ALL HISTORY PAGES
    # ---------------------------------------------

    while True:

        for history_item in response.get(
            "history",
            []
        ):

            for added_item in history_item.get(
                "messagesAdded",
                []
            ):

                message = added_item.get(
                    "message",
                    {}
                )

                labels = message.get(
                    "labelIds",
                    []
                )

                if "INBOX" in labels:

                    message_id = message.get("id")

                    if message_id:
                        email_ids.add(message_id)

        next_page_token = response.get(
            "nextPageToken"
        )

        if not next_page_token:
            break

        response = service.users().history().list(
            userId="me",
            startHistoryId=str(start_history_id),
            historyTypes=["messageAdded"],
            labelId="INBOX",
            pageToken=next_page_token
        ).execute()

        latest_history_id = response.get(
            "historyId",
            latest_history_id
        )

    # ---------------------------------------------
    # RETRIEVE COMPLETE EMAIL DETAILS
    # ---------------------------------------------

    email_list = []
    retrieval_failures = []

    for message_id in email_ids:

        try:

            email_details = get_email_details(
                service,
                message_id
            )

            email_list.append(
                email_details
            )

        except Exception as error:

            retrieval_failures.append({
                "message_id": message_id,
                "error": str(error)
            })

    # ---------------------------------------------
    # PREVENT HISTORY CURSOR ADVANCEMENT
    # WHEN ANY MESSAGE RETRIEVAL FAILS
    # ---------------------------------------------

    if retrieval_failures:

        failed_ids = [
            item["message_id"]
            for item in retrieval_failures
        ]

        raise RuntimeError(
            "Gmail message retrieval failed for "
            f"{len(retrieval_failures)} message(s). "
            "The monitoring history cursor was not advanced. "
            f"Failed message IDs: {failed_ids}"
        )

    # ---------------------------------------------
    # RETURN SUCCESSFUL RESULTS
    # ---------------------------------------------

    return {

        "messages": email_list,

        "history_id": str(latest_history_id)

    }


    email_ids = set()

    response = service.users().history().list(
        userId="me",
        startHistoryId=str(start_history_id),
        historyTypes=["messageAdded"],
        labelId="INBOX"
    ).execute()

    latest_history_id = response.get(
        "historyId",
        start_history_id
    )

    while True:

        for history_item in response.get(
            "history",
            []
        ):

            for added_item in history_item.get(
                "messagesAdded",
                []
            ):

                message = added_item.get(
                    "message",
                    {}
                )

                if "INBOX" in message.get(
                    "labelIds",
                    []
                ):

                    message_id = message.get("id")

                    if message_id:
                        email_ids.add(message_id)

        next_page_token = response.get(
            "nextPageToken"
        )

        if not next_page_token:
            break

        response = service.users().history().list(
            userId="me",
            startHistoryId=str(start_history_id),
            historyTypes=["messageAdded"],
            labelId="INBOX",
            pageToken=next_page_token
        ).execute()

        latest_history_id = response.get(
            "historyId",
            latest_history_id
        )

    email_list = []

    for message_id in email_ids:

        try:

            email_details = get_email_details(
                service,
                message_id
            )

            email_list.append(email_details)

        except Exception as error:

            print(
                f"Could not retrieve new email "
                f"{message_id}: {error}"
            )

    return {

        "messages": email_list,

        "history_id": str(latest_history_id)

    }


# =========================================================
# CHECK GMAIL HISTORY EXPIRATION
# =========================================================

def is_history_id_expired(error):

    if isinstance(error, HttpError):

        return error.resp.status == 404

    return False


# =========================================================
# GMAIL CONNECTION VALIDATION
# =========================================================

def validate_gmail_connection(service):

    try:

        profile = get_gmail_profile(service)

        return {

            "connected": True,

            "email": profile.get(
                "emailAddress",
                "Unknown"
            ),

            "history_id": str(
                profile.get("historyId", "")
            )

        }

    except Exception as error:

        return {

            "connected": False,

            "email": None,

            "history_id": None,

            "error": str(error)

        }
