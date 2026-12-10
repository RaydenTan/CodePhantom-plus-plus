from flask import Flask, render_template, request

from engine.catalog import GROUPS, TOOLS
from engine.decode import decode
from engine.encode import encode
from engine import extra, geo, media, steganography


app = Flask(__name__)

GOOGLE_FORM_URL = (
    "https://docs.google.com/forms/d/e/"
    "1FAIpQLSfh0nX4lbgszl9aVP8KP5bFTWENFvcWhzC3ikA0rpgCnPX-cA/viewform"
)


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


if __name__ == "__main__":
    app.run(debug=True)
