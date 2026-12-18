"""Rendering of the pages and of the configuration backup."""

from html import escape

from honeypot.deception.iot.web.devices import (
    BACKUP_PATH,
    LOGIN_PATH,
    LOGOUT_PATH,
    Action,
    Device,
    Field,
    Form,
    Page,
)

Facts = dict[str, str]
"""Values of the ``{placeholders}`` in the pages."""
Values = dict[tuple[str, str], str]
"""Settings a source changed, by form path and field name."""

_STYLE = (
    "body{{margin:0;font:14px Arial,Helvetica,sans-serif;color:#222;background:#f2f2f2}}"
    "header{{background:{colour};color:#fff;padding:14px 24px;font-size:20px}}"
    "nav{{background:#ddd;padding:8px 24px}}nav a{{margin-right:18px;color:#222}}"
    "main{{background:#fff;margin:20px 24px;padding:8px 24px 24px}}"
    "td{{padding:4px 18px 4px 0}}pre{{background:#eee;padding:10px}}.message{{color:#a40000}}"
)


def fill(text: str, facts: Facts) -> str:
    """Replace the placeholders. The text is the device's own, never a request's."""
    for name, value in facts.items():
        text = text.replace(f"{{{name}}}", value)
    return text


def current(form: Form, field: Field, facts: Facts, values: Values) -> str:
    """The value of a setting: what the source saved, or else the default."""
    saved = values.get((form.path, field.name))
    return fill(field.value, facts) if saved is None else saved


def _document(device: Device, name: str, title: str, content: str, *, menu: bool) -> bytes:
    links = "".join(
        f'<a href="{page.path}">{escape(page.title)}</a>' for page in device.pages if menu
    )
    if menu and device.basic_realm is None:
        links += f'<a href="{LOGOUT_PATH}">Log out</a>'
    return (
        "<!DOCTYPE html>\n"
        f"<html><head><title>{escape(name)} - {escape(title)}</title>"
        '<meta charset="utf-8">'
        f"<style>{_STYLE.format(colour=device.colour)}</style></head>\n"
        f"<body><header>{escape(name)}</header>{f'<nav>{links}</nav>' if links else ''}\n"
        f"<main><h2>{escape(title)}</h2>\n{content}</main></body></html>\n"
    ).encode()


def _control(field: Field, value: str) -> str:
    if field.kind == "select":
        choices = field.options if value in field.options else (value, *field.options)
        options = "".join(
            f"<option{' selected' if option == value else ''}>{escape(option)}</option>"
            for option in choices
        )
        return f'<select name="{field.name}">{options}</select>'
    shown = "" if field.kind in ("password", "file") else f' value="{escape(value)}"'
    return f'<input type="{field.kind}" name="{field.name}"{shown}>'


def _form(form: Form, facts: Facts, values: Values) -> str:
    rows = "".join(
        f"<tr><td>{escape(field.label)}</td>"
        f"<td>{_control(field, current(form, field, facts, values))}</td></tr>"
        for field in form.fields
    )
    upload = any(field.kind == "file" for field in form.fields)
    encoding = ' enctype="multipart/form-data"' if upload else ""
    return (
        f"<h3>{escape(form.title)}</h3>"
        f'<form method="post" action="{form.path}"{encoding}><table>{rows}</table>'
        f'<input type="submit" value="{escape(form.submit)}"></form>\n'
    )


def render_page(
    device: Device,
    name: str,
    page: Page,
    facts: Facts,
    values: Values,
    *,
    users: tuple[str, ...] = (),
    message: str = "",
    output: str | None = None,
) -> bytes:
    """A page with its current settings, after an optional message and command output."""
    parts = [f'<p class="message">{escape(message)}</p>\n'] if message else []
    if output is not None:
        parts.append(f"<pre>{escape(output)}</pre>\n")
    if page.image:
        parts.append(f'<img src="{page.image}" width="640" height="480" alt="">\n')
    rows = [(label, fill(value, facts)) for label, value in page.rows]
    if any(form.action is Action.ADD_USER for form in page.forms):
        rows += [(user, "User") for user in users]
    if rows:
        cells = "".join(
            f"<tr><td>{escape(label)}</td><td>{escape(value)}</td></tr>" for label, value in rows
        )
        parts.append(f"<table>{cells}</table>\n")
    parts.extend(_form(form, facts, values) for form in page.forms)
    if page.backup:
        parts.append(
            f'<h3>Backup</h3><p><a href="{BACKUP_PATH}">Download the configuration</a></p>\n'
        )
    return _document(device, name, page.title, "".join(parts), menu=True)


def render_login(device: Device, name: str, message: str = "") -> bytes:
    note = f'<p class="message">{escape(message)}</p>' if message else ""
    content = (
        f'{note}<form method="post" action="{LOGIN_PATH}"><table>'
        '<tr><td>User name</td><td><input type="text" name="username"></td></tr>'
        '<tr><td>Password</td><td><input type="password" name="password"></td></tr></table>'
        '<input type="submit" value="Log in"></form>\n'
    )
    return _document(device, name, "Log in", content, menu=False)


def render_backup(device: Device, facts: Facts, values: Values, accounts: dict[str, str]) -> bytes:
    """The configuration as text, with the decoy passwords such a file really has."""
    lines = [f"model={device.kind.value}", f"hostname={facts['hostname']}"]
    for number, (user, password) in enumerate(accounts.items(), start=1):
        lines += [f"user{number}_name={user}", f"user{number}_password={password}"]
    for page in device.pages:
        for form in page.forms:
            if form.action is Action.SAVE:
                lines += [
                    f"{field.name}={current(form, field, facts, values)}" for field in form.fields
                ]
    return "".join(f"{' '.join(line.splitlines())}\n" for line in lines).encode()
