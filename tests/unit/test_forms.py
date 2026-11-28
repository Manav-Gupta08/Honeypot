from honeypot.deception.web.forms import (
    MAX_PARTS,
    content_type_parameter,
    extract_xmlrpc_credentials,
    media_type,
    parse_json_fields,
    parse_multipart,
    parse_urlencoded,
)


def multipart(boundary: str, *parts: tuple[str, bytes]) -> bytes:
    body = b""
    for disposition, data in parts:
        body += f"--{boundary}\r\nContent-Disposition: {disposition}\r\n".encode()
        body += b"Content-Type: application/octet-stream\r\n\r\n" + data + b"\r\n"
    return body + f"--{boundary}--\r\n".encode()


def test_media_type_and_parameters() -> None:
    assert media_type("Multipart/Form-Data; boundary=abc") == "multipart/form-data"
    assert media_type(None) == ""
    assert content_type_parameter('multipart/form-data; boundary="a b"', "boundary") == "a b"
    assert content_type_parameter("multipart/form-data; boundary=xyz", "boundary") == "xyz"
    assert content_type_parameter("text/plain", "boundary") is None


def test_parse_urlencoded_tolerates_bad_input() -> None:
    assert parse_urlencoded(b"a=1&b=%ZZ&c&d=%E2%82%AC") == [
        ("a", "1"),
        ("b", "%ZZ"),
        ("c", ""),
        ("d", "€"),
    ]
    assert len(parse_urlencoded(b"&".join(b"k=v" for _ in range(1000)))) == MAX_PARTS


def test_parse_multipart_fields_and_files() -> None:
    body = multipart(
        "XyZ",
        ('form-data; name="title"', b"hello"),
        ('form-data; name="upload"; filename="shell;1.php"', b"<?php echo 1; ?>"),
    )
    parts = parse_multipart(body, "XyZ")
    assert [(p.name, p.filename, p.data) for p in parts] == [
        ("title", None, b"hello"),
        ("upload", "shell;1.php", b"<?php echo 1; ?>"),
    ]
    assert parts[1].content_type == "application/octet-stream"


def test_parse_multipart_handles_garbage() -> None:
    assert parse_multipart(b"no boundaries here", "abc") == []
    assert parse_multipart(b"--abc\r\nbroken", "abc") == []
    assert parse_multipart(b"anything", "") == []
    assert parse_multipart(b"anything", "x" * 201) == []


def test_parse_multipart_is_bounded() -> None:
    body = multipart("b", *[('form-data; name="f"', b"x")] * 500)
    assert len(parse_multipart(body, "b")) == MAX_PARTS


def xmlrpc(method: str, *strings: str) -> bytes:
    params = "".join(f"<param><value><string>{s}</string></value></param>" for s in strings)
    return (
        f'<?xml version="1.0"?><methodCall><methodName>{method}</methodName>'
        f"<params>{params}</params></methodCall>"
    ).encode()


def test_xmlrpc_direct_call() -> None:
    assert extract_xmlrpc_credentials(xmlrpc("wp.getUsersBlogs", "admin", "secret")) == [
        ("admin", "secret")
    ]
    assert extract_xmlrpc_credentials(xmlrpc("wp.getProfile", "1", "editor", "pw")) == [
        ("editor", "pw")
    ]


def test_xmlrpc_multicall() -> None:
    calls = "".join(
        "<value><struct>"
        "<member><name>methodName</name><value><string>wp.getUsersBlogs</string></value></member>"
        "<member><name>params</name><value><array><data>"
        f"<value><string>admin</string></value><value>pass{index}</value>"
        "</data></array></value></member>"
        "</struct></value>"
        for index in range(3)
    )
    body = (
        "<?xml version='1.0'?><methodCall><methodName>system.multicall</methodName>"
        f"<params><param><value><array><data>{calls}</data></array></value></param></params>"
        "</methodCall>"
    ).encode()
    assert extract_xmlrpc_credentials(body) == [
        ("admin", "pass0"),
        ("admin", "pass1"),
        ("admin", "pass2"),
    ]


def test_xmlrpc_ignores_irrelevant_or_malformed_calls() -> None:
    assert extract_xmlrpc_credentials(xmlrpc("pingback.ping", "a", "b")) == []
    assert extract_xmlrpc_credentials(xmlrpc("wp.getUsersBlogs", "only-one")) == []
    assert extract_xmlrpc_credentials(b"<methodCall><unclosed>") == []
    assert extract_xmlrpc_credentials(b"<other/>") == []
    assert extract_xmlrpc_credentials(b"\xff\xfe<\x00") == []


def test_parse_json_fields() -> None:
    body = b'{"username": "admin", "password": "p@ss", "remember": true, "pin": 1234, "x": {}}'
    assert parse_json_fields(body) == {
        "username": "admin",
        "password": "p@ss",
        "remember": "true",
        "pin": "1234",
    }
    assert parse_json_fields(b'{"user": null, "list": [1]}') == {}


def test_parse_json_fields_rejects_bad_input() -> None:
    for body in (b"", b"not json", b"[1, 2]", b'"text"', b"\xff\xfe", b"[" * 100_000):
        assert parse_json_fields(body) == {}
