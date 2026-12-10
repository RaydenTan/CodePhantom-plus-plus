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
from engine import crypto, extra, geo, media, steganography


app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("FORCE_HTTPS_COOKIES", "").lower() == "true"
)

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
    )


@app.route("/settings")
def settings():
    return render_template("settings.html")


@app.route("/help")
def help_page():
    return render_template("help.html")


@app.route("/feedback")
def feedback():
    return render_template(
        "feedback.html",
        google_form_url=GOOGLE_FORM_URL,
    )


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
            session.clear()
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
    session.clear()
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
