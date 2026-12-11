import json
import os
import re
import unicodedata

import firebase_admin
from firebase_admin import auth, credentials, firestore


DEFAULT_ADMIN_EMAILS = (
    "testing856856@gmail.com",
    "neorayden1801@gmail.com",
    "mysepn035776@student.tenby.edu.my",
)


def normalize_ic_name(value):
    decomposed = unicodedata.normalize("NFKD", value or "")
    ascii_name = "".join(
        character
        for character in decomposed
        if not unicodedata.combining(character)
    )
    return re.sub(r"[^a-z0-9]+", " ", ascii_name.casefold()).strip()


def get_admin_emails():
    configured = os.environ.get("APP_ADMIN_EMAILS", "")
    emails = [
        email.strip().casefold()
        for email in configured.split(",")
        if email.strip()
    ]
    return set(emails or DEFAULT_ADMIN_EMAILS)


def get_firebase_app():
    try:
        return firebase_admin.get_app()
    except ValueError:
        pass

    service_account_json = os.environ.get("FIREBASE_SERVICE_ACCOUNT_JSON")
    credential = None

    if service_account_json:
        try:
            service_account = json.loads(service_account_json)
            credential = credentials.Certificate(service_account)
        except (json.JSONDecodeError, ValueError) as error:
            service_account_error = ValueError(
                "FIREBASE_SERVICE_ACCOUNT_JSON is invalid."
            )
            service_account_error.firebase_error_code = (
                "FIREBASE_SERVICE_ACCOUNT_INVALID"
            )
            raise service_account_error from error
    else:
        credentials_path = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS")
        if credentials_path:
            try:
                credential = credentials.Certificate(credentials_path)
            except (OSError, ValueError) as error:
                credential_error = ValueError(
                    "GOOGLE_APPLICATION_CREDENTIALS is invalid."
                )
                credential_error.firebase_error_code = (
                    "FIREBASE_CREDENTIAL_FILE_INVALID"
                )
                raise credential_error from error

    if credential is None:
        error = ValueError(
            "Set FIREBASE_SERVICE_ACCOUNT_JSON or "
            "GOOGLE_APPLICATION_CREDENTIALS on Render."
        )
        error.firebase_error_code = "FIREBASE_SERVICE_ACCOUNT_MISSING"
        raise error

    return firebase_admin.initialize_app(
        credential,
        {"projectId": os.environ.get("FIREBASE_PROJECT_ID", "codephantom-plus-plus")},
    )


def verify_id_token(token):
    if not token:
        raise ValueError("A Firebase ID token is required.")

    try:
        decoded = auth.verify_id_token(token, app=get_firebase_app())
    except Exception as error:
        code = getattr(error, "code", None)
        if not code:
            code = getattr(error, "firebase_error_code", None)
        if not code:
            code = error.__class__.__name__

        verification_error = ValueError(
            "The Firebase login session is invalid or expired."
        )
        verification_error.firebase_error_code = str(code)
        raise verification_error from error

    if not decoded.get("email_verified"):
        raise ValueError("A verified Google email is required.")

    email = decoded.get("email", "").strip().casefold()
    if not email:
        raise ValueError("The Google account does not have a verified email.")

    return {
        "uid": decoded["uid"],
        "email": email,
        "name": decoded.get("name", ""),
    }


def get_user_status(uid):
    db = firestore.client(app=get_firebase_app())
    document = db.collection("users").document(uid).get()
    if not document.exists:
        return None
    return document.to_dict()


def create_or_update_user(uid, email, full_name, status):
    db = firestore.client(app=get_firebase_app())
    normalized_name = normalize_ic_name(full_name)
    db.collection("users").document(uid).set(
        {
            "email": email,
            "fullName": full_name.strip(),
            "normalizedName": normalized_name,
            "status": status,
            "updatedAt": firestore.SERVER_TIMESTAMP,
        },
        merge=True,
    )


def request_user_status(uid, email, full_name):
    allowed_names = get_allowed_names()
    normalized_name = normalize_ic_name(full_name)
    if not normalized_name:
        raise ValueError("Enter your full name as shown on your IC.")

    matched = normalized_name in allowed_names
    status = "approved" if matched else "pending"
    create_or_update_user(uid, email, full_name, status)
    return status


def get_allowed_names():
    db = firestore.client(app=get_firebase_app())
    document = db.collection("config").document("allowedNames").get()
    if not document.exists:
        return set()

    data = document.to_dict() or {}
    names = data.get("names", [])
    return {
        normalize_ic_name(name)
        for name in names
        if normalize_ic_name(name)
    }


def get_allowed_names_with_originals():
    db = firestore.client(app=get_firebase_app())
    document = db.collection("config").document("allowedNames").get()
    if not document.exists:
        return []

    data = document.to_dict() or {}
    return sorted(
        str(name).strip()
        for name in data.get("names", [])
        if str(name).strip()
    )


def set_allowed_names(names):
    cleaned = sorted(
        {
            str(name).strip()
            for name in names
            if str(name).strip()
        },
        key=str.casefold,
    )
    db = firestore.client(app=get_firebase_app())
    db.collection("config").document("allowedNames").set(
        {
            "names": cleaned,
            "updatedAt": firestore.SERVER_TIMESTAMP,
        }
    )
    return cleaned


def list_pending_users():
    db = firestore.client(app=get_firebase_app())
    query = db.collection("users").where("status", "==", "pending").stream()
    users = []
    for document in query:
        data = document.to_dict() or {}
        users.append(
            {
                "uid": document.id,
                "email": data.get("email", ""),
                "fullName": data.get("fullName", ""),
                "normalizedName": data.get("normalizedName", ""),
            }
        )
    return sorted(users, key=lambda item: item["email"].casefold())


def set_user_status(uid, status):
    if status not in ("approved", "pending", "rejected"):
        raise ValueError("Unsupported user status.")

    db = firestore.client(app=get_firebase_app())
    db.collection("users").document(uid).set(
        {
            "status": status,
            "updatedAt": firestore.SERVER_TIMESTAMP,
        },
        merge=True,
    )
