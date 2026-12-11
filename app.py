import hmac
import os
import secrets
from functools import wraps
from urllib.parse import urlsplit

from flask import (
    Flask,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from engine.catalog import GROUPS, TOOLS
from engine.decode import decode
from engine.encode import encode
from engine import (
    crypto,
    extra,
    firebase_auth,
    geo,
    media,
    steganography,
    tool_guides,
)


app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_EXPIRES"] = None
app.config["PERMANENT_SESSION_LIFETIME"] = 0
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("FORCE_HTTPS_COOKIES", "").lower() == "true"
)


@app.after_request
def add_security_headers(response):
    response.headers["Cross-Origin-Opener-Policy"] = (
        "same-origin-allow-popups"
    )
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    return response

FIREBASE_CONFIG = {
    "apiKey": os.environ.get(
        "FIREBASE_API_KEY",
        "AIzaSyAqqJcFZKvErF3aSTjlsPGLRWBFA5Wz_x0",
    ),
    "authDomain": os.environ.get(
        "FIREBASE_AUTH_DOMAIN",
        "codephantom-plus-plus.firebaseapp.com",
    ),
    "projectId": os.environ.get(
        "FIREBASE_PROJECT_ID",
        "codephantom-plus-plus",
    ),
    "storageBucket": os.environ.get(
        "FIREBASE_STORAGE_BUCKET",
        "codephantom-plus-plus.firebasestorage.app",
    ),
    "messagingSenderId": os.environ.get(
        "FIREBASE_MESSAGING_SENDER_ID",
        "325019456731",
    ),
    "appId": os.environ.get(
        "FIREBASE_APP_ID",
        "1:325019456731:web:b7315056869551d94428fe",
    ),
    "measurementId": os.environ.get(
        "FIREBASE_MEASUREMENT_ID",
        "G-P8CKDQTQHF",
    ),
}

GOOGLE_FORM_URL = (
    "https://docs.google.com/forms/d/e/"
    "1FAIpQLSfh0nX4lbgszl9aVP8KP5bFTWENFvcWhzC3ikA0rpgCnPX-cA/viewform"
)


def friend_login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("friend_authenticated"):
            return redirect(
                url_for("friend_login", next=request.path)
            )
        return view(*args, **kwargs)

    return wrapped


def approved_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not (
            session.get("approved_uid")
            or session.get("admin_uid")
        ):
            return redirect(url_for("firebase_login"))
        return view(*args, **kwargs)

    return wrapped


def require_csrf(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if request.method == "GET":
            return view(*args, **kwargs)

        submitted = request.headers.get("X-CSRF-Token", "")
        expected = session.get("csrf_token", "")
        if not submitted or not expected or not hmac.compare_digest(
            submitted, expected
        ):
            return jsonify(
                {
                    "error": "Invalid or expired security token.",
                    "firebaseErrorCode": "INVALID_OR_EXPIRED_CSRF",
                }
            ), 403
        return view(*args, **kwargs)

    return wrapped


def get_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def require_admin_token():
    data = request.get_json(silent=True) or {}
    authorization = request.headers.get("Authorization", "")
    bearer_token = (
        authorization.removeprefix("Bearer ").strip()
        if authorization.startswith("Bearer ")
        else ""
    )
    token = data.get("idToken", "") or bearer_token
    identity = firebase_auth.verify_id_token(token)
    if identity["email"] not in firebase_auth.get_admin_emails():
        raise ValueError("This account is not an admin.")
    return identity


def require_admin_identity():
    session_email = session.get("admin_email", "").strip().casefold()
    if (
        session.get("admin_uid")
        and session_email in firebase_auth.get_admin_emails()
    ):
        return {
            "uid": session["admin_uid"],
            "email": session_email,
        }
    return require_admin_token()


def safe_next_path(value):
    if not value:
        return "/encrypt"

    parsed = urlsplit(value)
    if parsed.scheme or parsed.netloc or not value.startswith("/"):
        return "/encrypt"
    return value


def resolve_crypto_passkey(layer, submitted_passkey):
    if layer == "friend":
        passkey = os.environ.get("APP_PASSCODE")
        if not passkey:
            raise ValueError(
                "The friend passcode is not configured on the server."
            )
        return passkey

    if layer == "private":
        passkey = submitted_passkey.strip()
        if not passkey:
            raise ValueError("Enter your private passkey.")
        return passkey

    raise ValueError("Choose a valid security layer.")


def get_int_setting(name, default):
    value = request.form.get(name, str(default)).strip()
    try:
        return int(value)
    except (ValueError, TypeError) as exc:
        raise ValueError(
            f"{name.replace('_', ' ').title()} must be a whole number."
        ) from exc


def process_text(action, message, mode, options):
    if mode in extra.EXTRA_MODES:
        processor = extra.encode if action == "encode" else extra.decode
        return processor(message, mode, key=options["key"])

    processor = encode if action == "encode" else decode
    return processor(message, mode, **options)


def process_request(action, group, mode, options):
    message = request.form.get("message", "")

    if group == "visual":
        if action == "encode":
            return media.encode(mode, message), "image"
        return media.decode(request.files.get("file")), "text"

    if group == "steg":
        upload = request.files.get("file")
        if action == "encode":
            return steganography.encode(mode, upload, message), "image"
        return steganography.decode(mode, upload), "text"

    if group == "geo":
        if action == "encode":
            return geo.encode(
                mode,
                request.form.get("latitude", ""),
                request.form.get("longitude", ""),
            ), "text"
        return geo.decode(mode, message), "text"

    return process_text(action, message, mode, options), "text"


@app.route("/", methods=["GET", "POST"])
@approved_required
def home():
    result = ""
    error = ""
    message = ""
    mode = ""
    page = request.args.get("page", "home")
    group = request.args.get("group", "")
    mode = request.args.get("mode", "")
    action = "decode"
    output_kind = "text"

    key = ""
    shift = 3
    rails = 3
    a = 5
    b = 8
    direction = "right"
    columns = 3
    latitude = ""
    longitude = ""

    if request.method == "POST":
        action = request.form.get("action", "decode").strip().lower()
        page = request.form.get("page", action)
        group = request.form.get("group", "")
        mode = request.form.get("mode", "").strip().lower()
        message = request.form.get("message", "")
        key = request.form.get("key", "").strip()
        direction = request.form.get("direction", "right").strip().lower()
        latitude = request.form.get("latitude", "")
        longitude = request.form.get("longitude", "")

        try:
            shift = get_int_setting("shift", 3)
            rails = get_int_setting("rails", 3)
            a = get_int_setting("a", 5)
            b = get_int_setting("b", 8)
            columns = get_int_setting("columns", 3)
            options = {
                "key": key or None,
                "shift": shift,
                "rails": rails,
                "a": a,
                "b": b,
                "direction": direction,
                "columns": columns,
            }

            if action not in ("encode", "decode"):
                raise ValueError("Unknown action.")
            if group not in GROUPS:
                raise ValueError("Choose a tool group.")
            if (group, mode) not in TOOLS:
                raise ValueError("Choose a supported tool.")

            result, output_kind = process_request(
                action, group, mode, options
            )
        except (ValueError, KeyError) as exc:
            error = str(exc)
        except Exception:
            app.logger.exception("Unexpected encoding/decoding error.")
            error = (
                "Something went wrong while processing your request. "
                "Please check the input and try again."
            )

    if page not in ("home", "encode", "decode"):
        page = "home"
    if page not in ("encode", "decode"):
        group = ""
        mode = ""
    if group not in GROUPS:
        group = ""
    if group and (group, mode) not in TOOLS:
        mode = ""

    tool = TOOLS.get((group, mode))
    group_details = GROUPS.get(group)

    return render_template(
        "workbench.html",
        result=result,
        error=error,
        message=message,
        mode=mode,
        action=action,
        page=page,
        group=group,
        groups=GROUPS,
        group_details=group_details,
        tool=tool,
        output_kind=output_kind,
        key=key,
        shift=shift,
        rails=rails,
        a=a,
        b=b,
        direction=direction,
        columns=columns,
        latitude=latitude,
        longitude=longitude,
        is_admin=bool(session.get("admin_uid")),
        firebase_config=FIREBASE_CONFIG,
    )


@app.route("/settings")
def settings():
    return render_template(
        "settings.html",
        is_admin=bool(session.get("admin_uid")),
        is_authenticated=bool(
            session.get("approved_uid") or session.get("admin_uid")
        ),
    )


@app.route("/help")
def help_page():
    return render_template(
        "help.html",
        groups=GROUPS,
        tool_guides=tool_guides.TOOL_GUIDES,
    )


@app.route("/feedback")
def feedback():
    return render_template(
        "feedback.html",
        google_form_url=GOOGLE_FORM_URL,
    )


@app.route("/login")
def firebase_login():
    if session.get("approved_uid") or session.get("admin_uid"):
        return redirect(url_for("home", page="home"))

    return render_template(
        "firebase_login.html",
        firebase_config=FIREBASE_CONFIG,
        csrf_token=get_csrf_token(),
    )


@app.route("/logout")
def firebase_logout():
    session.clear()
    response = redirect(url_for("firebase_login"))
    response.delete_cookie("session")
    return response


@app.route("/api/auth/verify", methods=["POST"])
@require_csrf
def api_auth_verify():
    data = request.get_json(silent=True) or {}
    try:
        identity = firebase_auth.verify_id_token(data.get("idToken", ""))
        if identity["email"] in firebase_auth.get_admin_emails():
            session["admin_uid"] = identity["uid"]
            session["admin_email"] = identity["email"]
            session["approved_uid"] = identity["uid"]
            session["approved_email"] = identity["email"]
            return jsonify(
                {
                    "status": "approved",
                    "email": identity["email"],
                    "fullName": identity["name"],
                    "admin": True,
                }
            )

        session["approved_uid"] = identity["uid"]
        session["approved_email"] = identity["email"]
        session.pop("admin_uid", None)
        session.pop("admin_email", None)

        return jsonify(
            {
                "status": "approved",
                "email": identity["email"],
                "fullName": identity["name"],
                "admin": False,
            }
        )
    except ValueError as error:
        code = getattr(error, "firebase_error_code", "UNKNOWN")
        app.logger.warning(
            "Firebase ID-token verification failed: code=%s",
            code,
        )
        return jsonify(
            {
                "error": str(error),
                "firebaseErrorCode": code,
            }
        ), 400
    except Exception:
        app.logger.exception("Firebase authentication verification failed.")
        return jsonify({"error": "Authentication service unavailable."}), 503


@app.route("/api/auth/csrf", methods=["GET"])
def api_auth_csrf():
    return jsonify({"csrfToken": get_csrf_token()})


@app.route("/api/auth/request", methods=["POST"])
@require_csrf
def api_auth_request():
    data = request.get_json(silent=True) or {}
    try:
        identity = firebase_auth.verify_id_token(data.get("idToken", ""))
        status = firebase_auth.request_user_status(
            identity["uid"],
            identity["email"],
            data.get("fullName", ""),
        )

        if status == "approved":
            session["approved_uid"] = identity["uid"]
            session["approved_email"] = identity["email"]
        else:
            session.pop("approved_uid", None)
            session.pop("approved_email", None)

        return jsonify({"status": status, "email": identity["email"]})
    except ValueError as error:
        code = getattr(error, "firebase_error_code", "UNKNOWN")
        app.logger.warning(
            "Firebase approval-token verification failed: code=%s",
            code,
        )
        return jsonify(
            {
                "error": str(error),
                "firebaseErrorCode": code,
            }
        ), 400
    except Exception:
        app.logger.exception("Firebase approval request failed.")
        return jsonify({"error": "Approval service unavailable."}), 503


@app.route("/admin")
def admin_page():
    server_admin = bool(
        session.get("admin_uid")
        and session.get("admin_email", "").strip().casefold()
        in firebase_auth.get_admin_emails()
    )
    return render_template(
        "admin.html",
        firebase_config=FIREBASE_CONFIG,
        csrf_token=get_csrf_token(),
        server_admin=server_admin,
        admin_email=session.get("admin_email", ""),
    )


@app.route("/api/admin/status", methods=["POST"])
@require_csrf
def api_admin_status():
    try:
        identity = require_admin_token()
        session["admin_uid"] = identity["uid"]
        session["admin_email"] = identity["email"]
        return jsonify({"admin": True, "email": identity["email"]})
    except ValueError as error:
        code = getattr(error, "firebase_error_code", "UNKNOWN")
        app.logger.warning(
            "Firebase admin-token verification failed: code=%s",
            code,
        )
        return jsonify(
            {
                "error": str(error),
                "firebaseErrorCode": code,
            }
        ), 403
    except Exception:
        app.logger.exception("Admin verification failed.")
        return jsonify({"error": "Admin service unavailable."}), 503


@app.route("/api/admin/allowed-names", methods=["GET", "POST"])
@app.route("/api/admin/allowed-names/", methods=["GET", "POST"])
@require_csrf
def api_admin_allowed_names():
    try:
        require_admin_identity()
        if request.method == "GET":
            return jsonify(
                {"names": firebase_auth.get_allowed_names_with_originals()}
            )

        data = request.get_json(silent=True) or {}
        action = data.get("action")
        name = data.get("name", "")
        names = firebase_auth.get_allowed_names_with_originals()

        if action == "add":
            names.append(name)
        elif action == "remove":
            names = [
                existing
                for existing in names
                if firebase_auth.normalize_ic_name(existing)
                != firebase_auth.normalize_ic_name(name)
            ]
        else:
            raise ValueError("Choose add or remove.")

        updated = firebase_auth.set_allowed_names(names)
        return jsonify({"names": updated})
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    except Exception:
        app.logger.exception("Allowed-name administration failed.")
        return jsonify({"error": "Admin service unavailable."}), 503


@app.route("/api/admin/pending-users", methods=["POST"])
@require_csrf
def api_admin_pending_users():
    try:
        require_admin_identity()
        return jsonify({"users": firebase_auth.list_pending_users()})
    except ValueError as error:
        return jsonify({"error": str(error)}), 403
    except Exception:
        app.logger.exception("Pending-user administration failed.")
        return jsonify({"error": "Admin service unavailable."}), 503


@app.route("/api/admin/users/<uid>/status", methods=["POST"])
@require_csrf
def api_admin_user_status(uid):
    try:
        require_admin_identity()
        data = request.get_json(silent=True) or {}
        firebase_auth.set_user_status(uid, data.get("status", ""))
        return jsonify({"status": data.get("status")})
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    except Exception:
        app.logger.exception("User-status administration failed.")
        return jsonify({"error": "Admin service unavailable."}), 503


@app.route("/friend-login", methods=["GET", "POST"])
def friend_login():
    error = ""
    next_path = safe_next_path(
        request.form.get("next")
        if request.method == "POST"
        else request.args.get("next")
    )

    if request.method == "POST":
        expected = os.environ.get("APP_PASSCODE")
        submitted = request.form.get("passcode", "")

        if not expected:
            error = "APP_PASSCODE is not configured on the server."
        elif not submitted:
            error = "Enter the friend passcode."
        elif hmac.compare_digest(submitted, expected):
            session["friend_authenticated"] = True
            return redirect(next_path)
        else:
            error = "The friend passcode is incorrect."

    return render_template(
        "friend_login.html",
        error=error,
        next_path=next_path,
    )


@app.route("/friend-logout")
def friend_logout():
    session.pop("friend_authenticated", None)
    return redirect(url_for("friend_login"))


@app.route("/encrypt", methods=["GET", "POST"])
@friend_login_required
def encrypt_route():
    result = ""
    error = ""
    layer = request.form.get("layer", "friend") if request.method == "POST" else "friend"

    if request.method == "POST":
        try:
            passkey = resolve_crypto_passkey(
                layer,
                request.form.get("passkey", ""),
            )
            result = crypto.encrypt_message(
                request.form.get("message", ""),
                passkey,
            )
        except ValueError as exc:
            error = str(exc)

    return render_template(
        "crypto.html",
        action="encrypt",
        layer=layer,
        result=result,
        error=error,
    )


@app.route("/decrypt", methods=["GET", "POST"])
@friend_login_required
def decrypt_route():
    result = ""
    error = ""
    layer = request.form.get("layer", "friend") if request.method == "POST" else "friend"

    if request.method == "POST":
        try:
            passkey = resolve_crypto_passkey(
                layer,
                request.form.get("passkey", ""),
            )
            result = crypto.decrypt_message(
                request.form.get("message", ""),
                passkey,
            )
        except ValueError as exc:
            error = str(exc)

    return render_template(
        "crypto.html",
        action="decrypt",
        layer=layer,
        result=result,
        error=error,
    )


@app.route("/generate-private-passkey", methods=["POST"])
@friend_login_required
def generate_private_passkey():
    return jsonify({"passkey": crypto.generate_private_passkey()})


if __name__ == "__main__":
    app.run(debug=True)
