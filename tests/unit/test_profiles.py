from pathlib import Path

import pytest

from honeypot.deception.web.http.profiles import (
    ProfileError,
    builtin_profiles,
    load_builtin_profile,
    load_profile_directory,
)
from honeypot.deception.web.http.settings import HTTPSettings


def make_profile(tmp_path: Path, yaml_text: str, files: dict[str, str] | None = None) -> Path:
    root = tmp_path / "profile"
    root.mkdir()
    (root / "profile.yaml").write_text(yaml_text)
    for name, content in (files or {}).items():
        (root / name).write_text(content)
    return root


def test_builtin_profiles_load() -> None:
    assert builtin_profiles() == ["nginx-default", "wordpress"]
    for name in builtin_profiles():
        profile = load_builtin_profile(name)
        assert profile.name == name
        assert profile.server == "nginx/1.18.0 (Ubuntu)"


def test_nginx_default_profile() -> None:
    profile = load_builtin_profile("nginx-default")
    assert profile.interaction_level == 1
    match = profile.match("GET", "/")
    assert match.route is not None
    assert match.method_allowed
    assert b"Welcome to nginx!" in match.route.response.body
    not_found = profile.not_found()
    assert not_found.status == 404
    assert b"<center>nginx/1.18.0 (Ubuntu)</center>" in not_found.body
    assert b"404 Not Found" in not_found.body


def test_wordpress_profile_routes() -> None:
    profile = load_builtin_profile("wordpress", {"site_title": "Acme & Sons"})
    home = profile.match("GET", "/").route
    assert home is not None
    assert b"Acme &amp; Sons" in home.response.body
    assert b'content="WordPress 6.4.3"' in home.response.body
    login_get = profile.match("GET", "/wp-login.php").route
    login_post = profile.match("POST", "/wp-login.php").route
    assert login_get is not None
    assert login_get.login is None
    assert login_post is not None
    assert login_post.login is not None
    assert login_post.login.username_field == "log"
    admin = profile.match("GET", "/wp-admin/options.php")
    assert admin.route is not None
    assert admin.route.response.status == 302
    assert profile.match("HEAD", "/").method_allowed
    assert not profile.match("DELETE", "/").method_allowed
    assert profile.match("GET", "/no-such-page").route is None
    users = profile.match("GET", "/wp-json/wp/v2/users").route
    assert users is not None
    assert users.response.content_type.startswith("application/json")


def test_variables_are_escaped_for_json(tmp_path: Path) -> None:
    root = make_profile(
        tmp_path,
        "name: t\ninteraction_level: 2\nvariables: {title: x}\nroutes:\n"
        '  - {path: /, content_type: application/json, body: \'{"t": "{{ title }}"}\'}\n',
    )
    profile = load_profile_directory(root, {"title": 'a"b'})
    route = profile.match("GET", "/").route
    assert route is not None
    assert route.response.body == b'{"t": "a\\"b"}'


def test_unknown_variables_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(ProfileError, match="unknown variables in settings: nope"):
        load_builtin_profile("wordpress", {"nope": "x"})
    root = make_profile(
        tmp_path, "name: t\ninteraction_level: 1\nroutes:\n  - {path: /, body: '{{ missing }}'}\n"
    )
    with pytest.raises(ProfileError, match="unknown placeholder"):
        load_profile_directory(root)


def test_unknown_builtin_profile() -> None:
    with pytest.raises(ProfileError, match="unknown profile 'nope'"):
        load_builtin_profile("nope")
    with pytest.raises(ProfileError, match="unknown profile"):
        load_builtin_profile("../wordpress")


@pytest.mark.parametrize(
    ("yaml_text", "message"),
    [
        ("name: t\ninteraction_level: 3\n", "interaction_level"),
        ("name: t\ninteraction_level: 1\nheaders: {Server: x}\n", "set automatically"),
        ("name: t\ninteraction_level: 1\nheaders: {'Bad Header': x}\n", "invalid header name"),
        ("name: t\ninteraction_level: 1\nroutes:\n  - {path: noslash}\n", "path"),
        ("name: t\ninteraction_level: 1\nroutes:\n  - {path: /, status: 204}\n", "204"),
        ("name: t\ninteraction_level: 1\nroutes:\n  - {path: /, methods: [get]}\n", "method"),
        ("name: t\ninteraction_level: 1\nroutes:\n  - {path: /}\n  - {path: /}\n", "more than one"),
        ("name: t\ninteraction_level: 1\nvariables: {server: x}\n", "reserved"),
        ("- not a mapping\n", "invalid"),
    ],
)
def test_invalid_profiles(tmp_path: Path, yaml_text: str, message: str) -> None:
    root = make_profile(tmp_path, yaml_text)
    with pytest.raises(ProfileError, match=message):
        load_profile_directory(root)


def test_body_files_cannot_escape_profile_directory(tmp_path: Path) -> None:
    (tmp_path / "secret.txt").write_text("secret")
    root = make_profile(
        tmp_path, "name: t\ninteraction_level: 1\nroutes:\n  - {path: /, body_file: link.html}\n"
    )
    (root / "link.html").symlink_to(tmp_path / "secret.txt")
    with pytest.raises(ProfileError, match="outside the profile directory"):
        load_profile_directory(root)
    traversal = "name: t\ninteraction_level: 1\nroutes:\n  - {path: /, body_file: ../secret.txt}\n"
    (root / "profile.yaml").write_text(traversal)
    with pytest.raises(ProfileError, match="body_file"):
        load_profile_directory(root)


def test_missing_body_file(tmp_path: Path) -> None:
    root = make_profile(
        tmp_path, "name: t\ninteraction_level: 1\nroutes:\n  - {path: /, body_file: a.html}\n"
    )
    with pytest.raises(ProfileError, match=r"file not found: a\.html"):
        load_profile_directory(root)


def test_error_page_runtime_placeholders(tmp_path: Path) -> None:
    root = make_profile(
        tmp_path,
        "name: t\ninteraction_level: 1\nserver: srv/1\nerror_page: e.html\n",
        {"e.html": "{{status}}|{{ reason }}|{{ server }}"},
    )
    profile = load_profile_directory(root)
    assert profile.error(405).body == b"405|Method Not Allowed|srv/1"
    assert profile.error(599).body == b"599||srv/1"
    assert profile.not_found().status == 404


def test_settings_reject_both_profile_sources(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="either profile or profile_path"):
        HTTPSettings.model_validate({"profile": "wordpress", "profile_path": str(tmp_path)})
    make_profile(tmp_path, "name: custom\ninteraction_level: 1\nroutes:\n  - {path: /, body: ok}\n")
    settings = HTTPSettings.model_validate(
        {"profile_path": "profile"}, context={"base_dir": tmp_path}
    )
    assert settings.profile_path == tmp_path / "profile"
    assert settings.load_profile().name == "custom"


@pytest.mark.parametrize(
    ("settings", "message"),
    [
        ({"profile": "nope"}, "unknown profile 'nope'"),
        ({"profile_path": "missing"}, "profile directory not found"),
        ({"profile": "wordpress", "variables": {"nope": "x"}}, "unknown variables"),
    ],
)
def test_settings_load_the_profile(
    tmp_path: Path, settings: dict[str, object], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        HTTPSettings.model_validate(settings, context={"base_dir": tmp_path})
