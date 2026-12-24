"""Redis 5 commands, run against an in-memory keyspace.

Commands behave as on Redis 5.0 for the data types the honeypot keeps (strings,
lists, hashes and sets), including error replies. Server commands report a
plausible server. Nothing is ever executed, written to disk or sent elsewhere:
``SAVE`` writes nothing, ``SLAVEOF`` connects to nothing, ``MODULE LOAD`` loads
nothing and Lua scripts are never run.
"""

import hashlib
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from honeypot.deception.database.common import (
    Classification,
    Enumeration,
    Finding,
    glob_match,
)
from honeypot.deception.database.common import detect_ransom_note as _ransom
from honeypot.deception.database.redis.keyspace import (
    DATABASES,
    Entry,
    Keyspace,
    entry_size,
)
from honeypot.deception.database.redis.resp import (
    NULL_ARRAY,
    OK,
    QUEUED,
    Error,
    Reply,
    Simple,
    render_command,
)

WRONGTYPE = Error("WRONGTYPE Operation against a key holding the wrong kind of value")
NOT_INTEGER = Error("ERR value is not an integer or out of range")
SYNTAX = Error("ERR syntax error")
OOM = Error("OOM command not allowed when used memory > 'maxmemory'.")
NO_KEY = Error("ERR no such key")
MAX_INT = 2**63 - 1
MIN_INT = -(2**63)
SCAN_DEFAULT_COUNT = 10

# Directories and file names that turn a database dump into an attack: cron jobs,
# SSH keys and web shells.
_SENSITIVE_DIRECTORY = re.compile(
    r"^/(?:root|home/[^/]+)/\.ssh/?$|^/var/spool/cron(?:/crontabs)?/?$|^/etc(?:/cron\.d)?/?$|"
    r"^/var/www(?:/|$)|^/usr/share/nginx|^/srv/|/public_html/?$|/htdocs/?$|/wwwroot/?$"
)
_SENSITIVE_FILENAME = re.compile(
    r"^(?:authorized_keys2?|root|crontab|[a-z_][a-z0-9_-]*\.php[0-9]?|[a-z0-9_.-]+\.(?:jsp|aspx?|so))$",
    re.IGNORECASE,
)
# Globals a Lua script may use to leave the sandbox. Redis does not load the package,
# io and os libraries, removes dofile and loadfile, and hides debug.
_LUA_ESCAPES = frozenset({"package", "io", "os", "require", "dofile", "loadfile", "debug"})
_LUA_NAME = re.compile(rb"[A-Za-z_][A-Za-z0-9_]*")
_LUA_SKIPPED = re.compile(
    rb'"(?:[^"\\\n]|\\.){0,4096}"|\'(?:[^\'\\\n]|\\.){0,4096}\'|--[^\n]{0,4096}'
)


@dataclass
class ServerState:
    """What all clients of one honeypot instance share."""

    version: str
    os: str
    run_id: str
    replication_id: str
    process_id: int
    started: float
    """Wall-clock time the server appears to have started."""
    connections_received: int = 0
    commands_processed: int = 0
    next_client_id: int = 3


@dataclass
class SourceState:
    """The data and configuration one source address sees."""

    keyspace: Keyspace
    config: dict[str, str]
    last_save: int
    changes: int = 0
    master: tuple[str, str] | None = None
    scripts: dict[str, bytes] = field(default_factory=dict)


@dataclass
class ClientState:
    client_id: int
    address: str
    port: int
    authenticated: bool
    created: float
    db: int = 0
    name: bytes = b""
    transaction: list[list[bytes]] | None = None
    transaction_failed: bool = False
    subscriptions: int = 0


@dataclass
class Outcome:
    reply: Reply
    operation: str
    classification: Classification
    close: bool = False
    credentials: tuple[str, str] | None = None
    """Username and password of an ``AUTH`` command, which is not a query."""


@dataclass
class Context:
    server: ServerState
    source: SourceState
    client: ClientState
    port: int
    """The port the client connected to."""
    requires_password: bool
    check_password: Callable[[str, str], bool]

    @property
    def keyspace(self) -> Keyspace:
        return self.source.keyspace

    def changed(self, count: int = 1) -> None:
        self.source.changes += count


Handler = Callable[[Context, list[bytes]], Reply]


class Many(list[Reply]):
    """Several replies to one command, sent one after the other."""


@dataclass(frozen=True)
class Command:
    name: str
    handler: Handler
    arity: int
    flags: tuple[str, ...]
    first_key: int = 0
    last_key: int = 0
    step: int = 0
    kinds: tuple[str, ...] = ()
    """Tags for every use: ``recon``, ``read``, ``write``, ``destruction`` and so on."""


COMMANDS: dict[str, Command] = {}


def command(
    name: str,
    arity: int,
    flags: str,
    keys: tuple[int, int, int] = (0, 0, 0),
    kinds: str = "",
) -> Callable[[Handler], Handler]:
    def register(handler: Handler) -> Handler:
        COMMANDS[name] = Command(
            name, handler, arity, tuple(flags.split()), *keys, kinds=tuple(kinds.split())
        )
        return handler

    return register


def _text(value: bytes) -> str:
    return value.decode("utf-8", "backslashreplace")


def parse_int(value: bytes) -> int | None:
    """Parse an integer the way Redis' ``string2ll`` does."""
    if not value or len(value) > 20:
        return None
    body = value[1:] if value[:1] == b"-" else value
    if not body.isdigit() or (len(body) > 1 and body[:1] == b"0") or body == b"":
        return None
    number = int(value)
    if number > MAX_INT or number < MIN_INT:
        return None
    if value == b"-0":
        return None
    return number


def _string(ctx: Context, key: bytes) -> bytes | Error | None:
    entry = ctx.keyspace.lookup(ctx.client.db, key)
    if entry is None:
        return None
    if not isinstance(entry.value, bytes):
        return WRONGTYPE
    return entry.value


def _list(ctx: Context, key: bytes) -> list[bytes] | Error | None:
    entry = ctx.keyspace.lookup(ctx.client.db, key)
    if entry is None:
        return None
    if not isinstance(entry.value, list):
        return WRONGTYPE
    return entry.value


def _expiry(ctx: Context, key: bytes) -> float | None:
    entry = ctx.keyspace.lookup(ctx.client.db, key)
    return entry.expires_at if entry is not None else None


def _size(ctx: Context, key: bytes) -> int:
    entry = ctx.keyspace.databases[ctx.client.db].get(key)
    return entry_size(key, entry) if entry is not None else 0


def _subcommand_error(name: str, arguments: list[bytes]) -> Error:
    return Error(
        f"ERR Unknown subcommand or wrong number of arguments for '{_text(arguments[1])}'. "
        f"Try {name} HELP."
    )


# Connection


@command("ping", -1, "stale fast")
def _ping(ctx: Context, arguments: list[bytes]) -> Reply:
    if len(arguments) > 2:
        return Error("ERR wrong number of arguments for 'ping' command")
    if ctx.client.subscriptions:
        return [b"pong", arguments[1] if len(arguments) == 2 else b""]
    return arguments[1] if len(arguments) == 2 else Simple("PONG")


@command("echo", 2, "fast")
def _echo(ctx: Context, arguments: list[bytes]) -> Reply:
    return arguments[1]


@command("select", 2, "loading stale fast")
def _select(ctx: Context, arguments: list[bytes]) -> Reply:
    index = parse_int(arguments[1])
    if index is None:
        return Error("ERR invalid DB index")
    if not 0 <= index < DATABASES:
        return Error("ERR DB index is out of range")
    ctx.client.db = index
    return OK


@command("swapdb", 3, "write fast", kinds="write")
def _swapdb(ctx: Context, arguments: list[bytes]) -> Reply:
    first = parse_int(arguments[1])
    second = parse_int(arguments[2])
    if first is None:
        return Error("ERR invalid first DB index")
    if second is None:
        return Error("ERR invalid second DB index")
    if not (0 <= first < DATABASES and 0 <= second < DATABASES):
        return Error("ERR DB index is out of range")
    databases = ctx.keyspace.databases
    databases[first], databases[second] = databases[second], databases[first]
    ctx.changed()
    return OK


@command("client", -2, "admin noscript")
def _client(ctx: Context, arguments: list[bytes]) -> Reply:
    sub = arguments[1].lower()
    client = ctx.client
    if sub == b"id" and len(arguments) == 2:
        return client.client_id
    if sub == b"getname" and len(arguments) == 2:
        return client.name or None
    if sub == b"setname" and len(arguments) == 3:
        name = arguments[2]
        if any(byte < 33 or byte > 126 for byte in name):
            return Error("ERR Client names cannot contain spaces, newlines or special characters.")
        client.name = name
        return OK
    if sub == b"list" and len(arguments) == 2:
        age = int(time.monotonic() - client.created)
        line = (
            f"id={client.client_id} addr={client.address}:{client.port} fd=8 "
            f"name={_text(client.name)} age={age} idle=0 flags=N db={client.db} sub=0 psub=0 "
            "multi=-1 qbuf=26 qbuf-free=32742 obl=0 oll=0 omem=0 events=r cmd=client\n"
        )
        return line.encode()
    if sub == b"kill" and len(arguments) >= 3:
        return Error("ERR No such client")
    if sub == b"reply" and len(arguments) == 3:
        return OK
    if sub == b"pause" and len(arguments) == 3:
        if parse_int(arguments[2]) is None:
            return Error("ERR timeout is not an integer or out of range")
        return OK
    if sub == b"help":
        return [line.encode() for line in _CLIENT_HELP]
    return _subcommand_error("CLIENT", arguments)


_CLIENT_HELP = (
    "CLIENT <subcommand> arg arg ... arg. Subcommands are:",
    "id                     -- Return the ID of the current connection.",
    "getname                -- Return the name of the current connection.",
    "kill <ip:port>         -- Kill connection made from <ip:port>.",
    "list [options ...]     -- Return information about client connections.",
    "pause <timeout>        -- Suspend all Redis clients for <timout> milliseconds.",
    "reply [on|off|skip]    -- Control the replies sent to the current connection.",
    "setname <name>         -- Assign the name <name> to the current connection.",
    "unblock <clientid> [TIMEOUT|ERROR] -- Unblock the specified blocked client.",
)


# Keys


@command("del", -2, "write", (1, -1, 1), kinds="write")
@command("unlink", -2, "write fast", (1, -1, 1), kinds="write")
def _del(ctx: Context, arguments: list[bytes]) -> Reply:
    removed = 0
    for key in arguments[1:]:
        if ctx.keyspace.lookup(ctx.client.db, key) is not None:
            ctx.keyspace.delete(ctx.client.db, key)
            removed += 1
    ctx.changed(removed)
    return removed


@command("exists", -2, "readonly fast", (1, -1, 1), kinds="read")
@command("touch", -2, "readonly fast", (1, -1, 1), kinds="read")
def _exists(ctx: Context, arguments: list[bytes]) -> Reply:
    return sum(ctx.keyspace.lookup(ctx.client.db, key) is not None for key in arguments[1:])


@command("type", 2, "readonly fast", (1, 1, 1), kinds="read")
def _type(ctx: Context, arguments: list[bytes]) -> Reply:
    entry = ctx.keyspace.lookup(ctx.client.db, arguments[1])
    return Simple("none" if entry is None else entry.type_name)


@command("keys", 2, "readonly sort_for_script", kinds="recon")
def _keys(ctx: Context, arguments: list[bytes]) -> Reply:
    pattern = arguments[1]
    found: list[Reply] = [
        key for key in ctx.keyspace.keys(ctx.client.db) if glob_match(pattern, key)
    ]
    return found


@command("scan", -2, "readonly random", kinds="recon")
def _scan(ctx: Context, arguments: list[bytes]) -> Reply:
    cursor = parse_int(arguments[1])
    if cursor is None or cursor < 0:
        return Error("ERR invalid cursor")
    pattern: bytes | None = None
    wanted_type: bytes | None = None
    count = SCAN_DEFAULT_COUNT
    position = 2
    while position < len(arguments):
        option = arguments[position].lower()
        if position + 1 >= len(arguments):
            return SYNTAX
        value = arguments[position + 1]
        if option == b"match":
            pattern = value
        elif option == b"count":
            parsed = parse_int(value)
            if parsed is None:
                return NOT_INTEGER
            if parsed < 1:
                return SYNTAX
            count = parsed
        elif option == b"type":
            wanted_type = value.lower()
        else:
            return SYNTAX
        position += 2
    keys = ctx.keyspace.keys(ctx.client.db)
    window = keys[cursor : cursor + max(count, 1)]
    following = cursor + len(window)
    found: list[Reply] = []
    for key in window:
        entry = ctx.keyspace.lookup(ctx.client.db, key)
        if entry is None:
            continue
        if pattern is not None and not glob_match(pattern, key):
            continue
        if wanted_type is not None and entry.type_name.encode() != wanted_type:
            continue
        found.append(key)
    next_cursor = b"0" if following >= len(keys) else str(following).encode()
    return [next_cursor, found]


@command("randomkey", 1, "readonly random", kinds="read")
def _randomkey(ctx: Context, arguments: list[bytes]) -> Reply:
    keys = ctx.keyspace.keys(ctx.client.db)
    return keys[len(keys) // 2] if keys else None


@command("dbsize", 1, "readonly fast", kinds="recon")
def _dbsize(ctx: Context, arguments: list[bytes]) -> Reply:
    return len(ctx.keyspace.keys(ctx.client.db))


def _set_expiry(ctx: Context, key: bytes, seconds: float) -> Reply:
    entry = ctx.keyspace.lookup(ctx.client.db, key)
    if entry is None:
        return 0
    if seconds <= 0:
        ctx.keyspace.delete(ctx.client.db, key)
    else:
        entry.expires_at = ctx.keyspace.now() + seconds
    ctx.changed()
    return 1


@command("expire", 3, "write fast", (1, 1, 1), kinds="write")
@command("pexpire", 3, "write fast", (1, 1, 1), kinds="write")
def _expire(ctx: Context, arguments: list[bytes]) -> Reply:
    amount = parse_int(arguments[2])
    if amount is None:
        return NOT_INTEGER
    divisor = 1000 if arguments[0].lower() == b"pexpire" else 1
    return _set_expiry(ctx, arguments[1], amount / divisor)


@command("expireat", 3, "write fast", (1, 1, 1), kinds="write")
@command("pexpireat", 3, "write fast", (1, 1, 1), kinds="write")
def _expireat(ctx: Context, arguments: list[bytes]) -> Reply:
    when = parse_int(arguments[2])
    if when is None:
        return NOT_INTEGER
    seconds = when / 1000 if arguments[0].lower() == b"pexpireat" else when
    return _set_expiry(ctx, arguments[1], seconds - time.time())


@command("ttl", 2, "readonly random fast", (1, 1, 1), kinds="read")
@command("pttl", 2, "readonly random fast", (1, 1, 1), kinds="read")
def _ttl(ctx: Context, arguments: list[bytes]) -> Reply:
    entry = ctx.keyspace.lookup(ctx.client.db, arguments[1])
    if entry is None:
        return -2
    if entry.expires_at is None:
        return -1
    remaining = max(0.0, entry.expires_at - ctx.keyspace.now())
    if arguments[0].lower() == b"pttl":
        return int(remaining * 1000)
    return int(remaining + 0.5)


@command("persist", 2, "write fast", (1, 1, 1), kinds="write")
def _persist(ctx: Context, arguments: list[bytes]) -> Reply:
    entry = ctx.keyspace.lookup(ctx.client.db, arguments[1])
    if entry is None or entry.expires_at is None:
        return 0
    entry.expires_at = None
    return 1


@command("rename", 3, "write", (1, 2, 1), kinds="write")
@command("renamenx", 3, "write fast", (1, 2, 1), kinds="write")
def _rename(ctx: Context, arguments: list[bytes]) -> Reply:
    source, target = arguments[1], arguments[2]
    entry = ctx.keyspace.lookup(ctx.client.db, source)
    if entry is None:
        return NO_KEY
    exclusive = arguments[0].lower() == b"renamenx"
    if source == target:
        return 0 if exclusive else OK
    if exclusive and ctx.keyspace.lookup(ctx.client.db, target) is not None:
        return 0
    ctx.keyspace.delete(ctx.client.db, source)
    if not ctx.keyspace.store(ctx.client.db, target, entry):
        return OOM
    ctx.changed()
    return 1 if exclusive else OK


@command("move", 3, "write fast", (1, 1, 1), kinds="write")
def _move(ctx: Context, arguments: list[bytes]) -> Reply:
    target = parse_int(arguments[2])
    if target is None or not 0 <= target < DATABASES:
        return Error("ERR index out of range")
    if target == ctx.client.db:
        return Error("ERR source and destination objects are the same")
    entry = ctx.keyspace.lookup(ctx.client.db, arguments[1])
    if entry is None or ctx.keyspace.lookup(target, arguments[1]) is not None:
        return 0
    ctx.keyspace.delete(ctx.client.db, arguments[1])
    ctx.keyspace.store(target, arguments[1], entry)
    ctx.changed()
    return 1


# Strings


@command("get", 2, "readonly fast", (1, 1, 1), kinds="read")
def _get(ctx: Context, arguments: list[bytes]) -> Reply:
    return _string(ctx, arguments[1])


@command("set", -3, "write denyoom", (1, 1, 1), kinds="write")
def _set(ctx: Context, arguments: list[bytes]) -> Reply:
    key, value = arguments[1], arguments[2]
    expires: float | None = None
    condition = b""
    keep_ttl = False
    position = 3
    while position < len(arguments):
        option = arguments[position].lower()
        if option in (b"nx", b"xx") and not condition:
            condition = option
        elif option == b"keepttl" and expires is None:
            keep_ttl = True
        elif option in (b"ex", b"px") and expires is None and position + 1 < len(arguments):
            amount = parse_int(arguments[position + 1])
            if amount is None:
                return NOT_INTEGER
            if amount <= 0:
                return Error("ERR invalid expire time in set")
            expires = amount / (1000 if option == b"px" else 1)
            position += 1
        else:
            return SYNTAX
        position += 1
    existing = ctx.keyspace.lookup(ctx.client.db, key)
    if (condition == b"nx" and existing is not None) or (condition == b"xx" and existing is None):
        return None
    deadline = ctx.keyspace.now() + expires if expires is not None else None
    if keep_ttl and existing is not None:
        deadline = existing.expires_at
    if not ctx.keyspace.store(ctx.client.db, key, Entry(value, deadline)):
        return OOM
    ctx.changed()
    return OK


@command("setnx", 3, "write denyoom fast", (1, 1, 1), kinds="write")
def _setnx(ctx: Context, arguments: list[bytes]) -> Reply:
    if ctx.keyspace.lookup(ctx.client.db, arguments[1]) is not None:
        return 0
    if not ctx.keyspace.store(ctx.client.db, arguments[1], Entry(arguments[2])):
        return OOM
    ctx.changed()
    return 1


@command("setex", 4, "write denyoom", (1, 1, 1), kinds="write")
@command("psetex", 4, "write denyoom", (1, 1, 1), kinds="write")
def _setex(ctx: Context, arguments: list[bytes]) -> Reply:
    amount = parse_int(arguments[2])
    if amount is None:
        return NOT_INTEGER
    if amount <= 0:
        return Error(f"ERR invalid expire time in {_text(arguments[0]).lower()}")
    seconds = amount / (1000 if arguments[0].lower() == b"psetex" else 1)
    entry = Entry(arguments[3], ctx.keyspace.now() + seconds)
    if not ctx.keyspace.store(ctx.client.db, arguments[1], entry):
        return OOM
    ctx.changed()
    return OK


@command("getset", 3, "write denyoom", (1, 1, 1), kinds="write")
def _getset(ctx: Context, arguments: list[bytes]) -> Reply:
    old = _string(ctx, arguments[1])
    if isinstance(old, Error):
        return old
    if not ctx.keyspace.store(ctx.client.db, arguments[1], Entry(arguments[2])):
        return OOM
    ctx.changed()
    return old


@command("mget", -2, "readonly fast", (1, -1, 1), kinds="read")
def _mget(ctx: Context, arguments: list[bytes]) -> Reply:
    values: list[Reply] = []
    for key in arguments[1:]:
        value = _string(ctx, key)
        values.append(value if isinstance(value, bytes) else None)
    return values


@command("mset", -3, "write denyoom", (1, -1, 2), kinds="write")
@command("msetnx", -3, "write denyoom", (1, -1, 2), kinds="write")
def _mset(ctx: Context, arguments: list[bytes]) -> Reply:
    name = _text(arguments[0]).upper()
    if len(arguments) % 2 == 0:
        return Error(f"ERR wrong number of arguments for {name}")
    pairs = list(zip(arguments[1::2], arguments[2::2], strict=True))
    if name == "MSETNX" and any(ctx.keyspace.lookup(ctx.client.db, key) for key, _ in pairs):
        return 0
    for key, value in pairs:
        if not ctx.keyspace.store(ctx.client.db, key, Entry(value)):
            return OOM
    ctx.changed(len(pairs))
    return 1 if name == "MSETNX" else OK


@command("append", 3, "write denyoom fast", (1, 1, 1), kinds="write")
def _append(ctx: Context, arguments: list[bytes]) -> Reply:
    old = _string(ctx, arguments[1])
    if isinstance(old, Error):
        return old
    value = (old or b"") + arguments[2]
    deadline = _expiry(ctx, arguments[1])
    if not ctx.keyspace.store(ctx.client.db, arguments[1], Entry(value, deadline)):
        return OOM
    ctx.changed()
    return len(value)


@command("strlen", 2, "readonly fast", (1, 1, 1), kinds="read")
def _strlen(ctx: Context, arguments: list[bytes]) -> Reply:
    value = _string(ctx, arguments[1])
    if isinstance(value, Error):
        return value
    return len(value or b"")


@command("getrange", 4, "readonly", (1, 1, 1), kinds="read")
def _getrange(ctx: Context, arguments: list[bytes]) -> Reply:
    start, end = parse_int(arguments[2]), parse_int(arguments[3])
    if start is None or end is None:
        return NOT_INTEGER
    value = _string(ctx, arguments[1])
    if isinstance(value, Error):
        return value
    data = value or b""
    start, end = _normalize_range(start, end, len(data))
    return data[start : end + 1] if start <= end else b""


def _increment(ctx: Context, key: bytes, amount: int) -> Reply:
    old = _string(ctx, key)
    if isinstance(old, Error):
        return old
    current = parse_int(old) if old is not None else 0
    if current is None:
        return NOT_INTEGER
    result = current + amount
    if not MIN_INT <= result <= MAX_INT:
        return Error("ERR increment or decrement would overflow")
    deadline = _expiry(ctx, key)
    if not ctx.keyspace.store(ctx.client.db, key, Entry(str(result).encode(), deadline)):
        return OOM
    ctx.changed()
    return result


@command("incr", 2, "write denyoom fast", (1, 1, 1), kinds="write")
def _incr(ctx: Context, arguments: list[bytes]) -> Reply:
    return _increment(ctx, arguments[1], 1)


@command("decr", 2, "write denyoom fast", (1, 1, 1), kinds="write")
def _decr(ctx: Context, arguments: list[bytes]) -> Reply:
    return _increment(ctx, arguments[1], -1)


@command("incrby", 3, "write denyoom fast", (1, 1, 1), kinds="write")
@command("decrby", 3, "write denyoom fast", (1, 1, 1), kinds="write")
def _incrby(ctx: Context, arguments: list[bytes]) -> Reply:
    amount = parse_int(arguments[2])
    if amount is None:
        return NOT_INTEGER
    return _increment(ctx, arguments[1], amount if arguments[0].lower() == b"incrby" else -amount)


# Lists


def _normalize_range(start: int, end: int, length: int) -> tuple[int, int]:
    if start < 0:
        start = max(0, length + start)
    if end < 0:
        end = length + end
    end = min(end, length - 1)
    return start, end


@command("lpush", -3, "write denyoom fast", (1, 1, 1), kinds="write")
@command("rpush", -3, "write denyoom fast", (1, 1, 1), kinds="write")
def _push(ctx: Context, arguments: list[bytes]) -> Reply:
    found = _list(ctx, arguments[1])
    if isinstance(found, Error):
        return found
    items = list(found or [])
    for item in arguments[2:]:
        if arguments[0].lower() == b"lpush":
            items.insert(0, item)
        else:
            items.append(item)
    deadline = _expiry(ctx, arguments[1])
    if not ctx.keyspace.store(ctx.client.db, arguments[1], Entry(items, deadline)):
        return OOM
    ctx.changed(len(arguments) - 2)
    return len(items)


@command("lpop", 2, "write fast", (1, 1, 1), kinds="write")
@command("rpop", 2, "write fast", (1, 1, 1), kinds="write")
def _pop(ctx: Context, arguments: list[bytes]) -> Reply:
    found = _list(ctx, arguments[1])
    if isinstance(found, Error) or not found:
        return found if isinstance(found, Error) else None
    before = _size(ctx, arguments[1])
    item = found.pop(0 if arguments[0].lower() == b"lpop" else -1)
    if not found:
        ctx.keyspace.delete(ctx.client.db, arguments[1])
    else:
        ctx.keyspace.resize(ctx.client.db, arguments[1], before)
    ctx.changed()
    return item


@command("llen", 2, "readonly fast", (1, 1, 1), kinds="read")
def _llen(ctx: Context, arguments: list[bytes]) -> Reply:
    found = _list(ctx, arguments[1])
    return found if isinstance(found, Error) else len(found or [])


@command("lrange", 4, "readonly", (1, 1, 1), kinds="read")
def _lrange(ctx: Context, arguments: list[bytes]) -> Reply:
    start, end = parse_int(arguments[2]), parse_int(arguments[3])
    if start is None or end is None:
        return NOT_INTEGER
    found = _list(ctx, arguments[1])
    if isinstance(found, Error):
        return found
    items = found or []
    start, end = _normalize_range(start, end, len(items))
    selected: list[Reply] = list(items[start : end + 1]) if start <= end else []
    return selected


@command("lindex", 3, "readonly", (1, 1, 1), kinds="read")
def _lindex(ctx: Context, arguments: list[bytes]) -> Reply:
    index = parse_int(arguments[2])
    if index is None:
        return NOT_INTEGER
    found = _list(ctx, arguments[1])
    if isinstance(found, Error):
        return found
    items = found or []
    if index < 0:
        index += len(items)
    return items[index] if 0 <= index < len(items) else None


# Hashes


def _hash(ctx: Context, key: bytes) -> dict[bytes, bytes] | Error | None:
    entry = ctx.keyspace.lookup(ctx.client.db, key)
    if entry is None:
        return None
    if not isinstance(entry.value, dict):
        return WRONGTYPE
    return entry.value


@command("hset", -4, "write denyoom fast", (1, 1, 1), kinds="write")
@command("hmset", -4, "write denyoom fast", (1, 1, 1), kinds="write")
def _hset(ctx: Context, arguments: list[bytes]) -> Reply:
    if len(arguments) % 2 == 1:
        return Error("ERR wrong number of arguments for HMSET")
    found = _hash(ctx, arguments[1])
    if isinstance(found, Error):
        return found
    fields = dict(found or {})
    added = 0
    for name, value in zip(arguments[2::2], arguments[3::2], strict=True):
        added += name not in fields
        fields[name] = value
    deadline = _expiry(ctx, arguments[1])
    if not ctx.keyspace.store(ctx.client.db, arguments[1], Entry(fields, deadline)):
        return OOM
    ctx.changed()
    return OK if arguments[0].lower() == b"hmset" else added


@command("hsetnx", 4, "write denyoom fast", (1, 1, 1), kinds="write")
def _hsetnx(ctx: Context, arguments: list[bytes]) -> Reply:
    found = _hash(ctx, arguments[1])
    if isinstance(found, Error):
        return found
    if found is not None and arguments[2] in found:
        return 0
    return _hset(ctx, [b"hset", *arguments[1:]])


@command("hget", 3, "readonly fast", (1, 1, 1), kinds="read")
def _hget(ctx: Context, arguments: list[bytes]) -> Reply:
    found = _hash(ctx, arguments[1])
    if isinstance(found, Error):
        return found
    return (found or {}).get(arguments[2])


@command("hmget", -3, "readonly fast", (1, 1, 1), kinds="read")
def _hmget(ctx: Context, arguments: list[bytes]) -> Reply:
    found = _hash(ctx, arguments[1])
    if isinstance(found, Error):
        return found
    return [(found or {}).get(name) for name in arguments[2:]]


@command("hgetall", 2, "readonly random", (1, 1, 1), kinds="read")
def _hgetall(ctx: Context, arguments: list[bytes]) -> Reply:
    found = _hash(ctx, arguments[1])
    if isinstance(found, Error):
        return found
    return [item for pair in (found or {}).items() for item in pair]


@command("hkeys", 2, "readonly sort_for_script", (1, 1, 1), kinds="read")
@command("hvals", 2, "readonly sort_for_script", (1, 1, 1), kinds="read")
def _hkeys(ctx: Context, arguments: list[bytes]) -> Reply:
    found = _hash(ctx, arguments[1])
    if isinstance(found, Error):
        return found
    fields = found or {}
    values: list[Reply] = list(fields if arguments[0].lower() == b"hkeys" else fields.values())
    return values


@command("hlen", 2, "readonly fast", (1, 1, 1), kinds="read")
def _hlen(ctx: Context, arguments: list[bytes]) -> Reply:
    found = _hash(ctx, arguments[1])
    return found if isinstance(found, Error) else len(found or {})


@command("hexists", 3, "readonly fast", (1, 1, 1), kinds="read")
def _hexists(ctx: Context, arguments: list[bytes]) -> Reply:
    found = _hash(ctx, arguments[1])
    return found if isinstance(found, Error) else int(arguments[2] in (found or {}))


@command("hdel", -3, "write fast", (1, 1, 1), kinds="write")
def _hdel(ctx: Context, arguments: list[bytes]) -> Reply:
    found = _hash(ctx, arguments[1])
    if isinstance(found, Error) or found is None:
        return found if isinstance(found, Error) else 0
    before = _size(ctx, arguments[1])
    removed = sum(found.pop(name, None) is not None for name in set(arguments[2:]))
    if not found:
        ctx.keyspace.delete(ctx.client.db, arguments[1])
    else:
        ctx.keyspace.resize(ctx.client.db, arguments[1], before)
    ctx.changed(removed)
    return removed


# Sets


def _set_members(ctx: Context, key: bytes) -> set[bytes] | Error | None:
    entry = ctx.keyspace.lookup(ctx.client.db, key)
    if entry is None:
        return None
    if not isinstance(entry.value, set):
        return WRONGTYPE
    return entry.value


@command("sadd", -3, "write denyoom fast", (1, 1, 1), kinds="write")
def _sadd(ctx: Context, arguments: list[bytes]) -> Reply:
    found = _set_members(ctx, arguments[1])
    if isinstance(found, Error):
        return found
    members = set(found or set())
    added = len(set(arguments[2:]) - members)
    members.update(arguments[2:])
    deadline = _expiry(ctx, arguments[1])
    if not ctx.keyspace.store(ctx.client.db, arguments[1], Entry(members, deadline)):
        return OOM
    ctx.changed(added)
    return added


@command("srem", -3, "write fast", (1, 1, 1), kinds="write")
def _srem(ctx: Context, arguments: list[bytes]) -> Reply:
    found = _set_members(ctx, arguments[1])
    if isinstance(found, Error) or found is None:
        return found if isinstance(found, Error) else 0
    before = _size(ctx, arguments[1])
    removed = len(found & set(arguments[2:]))
    found.difference_update(arguments[2:])
    if not found:
        ctx.keyspace.delete(ctx.client.db, arguments[1])
    else:
        ctx.keyspace.resize(ctx.client.db, arguments[1], before)
    ctx.changed(removed)
    return removed


@command("smembers", 2, "readonly sort_for_script", (1, 1, 1), kinds="read")
def _smembers(ctx: Context, arguments: list[bytes]) -> Reply:
    found = _set_members(ctx, arguments[1])
    if isinstance(found, Error):
        return found
    members: list[Reply] = [*sorted(found or set())]
    return members


@command("sismember", 3, "readonly fast", (1, 1, 1), kinds="read")
def _sismember(ctx: Context, arguments: list[bytes]) -> Reply:
    found = _set_members(ctx, arguments[1])
    return found if isinstance(found, Error) else int(arguments[2] in (found or set()))


@command("scard", 2, "readonly fast", (1, 1, 1), kinds="read")
def _scard(ctx: Context, arguments: list[bytes]) -> Reply:
    found = _set_members(ctx, arguments[1])
    return found if isinstance(found, Error) else len(found or set())


# Server


@command("flushdb", -1, "write", kinds="destruction")
@command("flushall", -1, "write", kinds="destruction")
def _flush(ctx: Context, arguments: list[bytes]) -> Reply:
    if len(arguments) > 2 or (len(arguments) == 2 and arguments[1].lower() != b"async"):
        return SYNTAX
    every = arguments[0].lower() == b"flushall"
    databases = ctx.keyspace.databases if every else [ctx.keyspace.databases[ctx.client.db]]
    count = sum(len(database) for database in databases)
    ctx.keyspace.flush(None if every else ctx.client.db)
    ctx.changed(max(count, 1))
    return OK


@command("save", 1, "admin noscript", kinds="administration")
def _save(ctx: Context, arguments: list[bytes]) -> Reply:
    ctx.source.last_save = int(time.time())
    ctx.source.changes = 0
    return OK


@command("bgsave", -1, "admin noscript", kinds="administration")
def _bgsave(ctx: Context, arguments: list[bytes]) -> Reply:
    if len(arguments) > 2 or (len(arguments) == 2 and arguments[1].lower() != b"schedule"):
        return SYNTAX
    ctx.source.last_save = int(time.time())
    ctx.source.changes = 0
    return Simple("Background saving started")


@command("bgrewriteaof", 1, "admin noscript", kinds="administration")
def _bgrewriteaof(ctx: Context, arguments: list[bytes]) -> Reply:
    return Simple("Background append only file rewriting started")


@command("lastsave", 1, "random fast", kinds="recon")
def _lastsave(ctx: Context, arguments: list[bytes]) -> Reply:
    return ctx.source.last_save


@command("time", 1, "random fast")
def _time(ctx: Context, arguments: list[bytes]) -> Reply:
    now = time.time()
    return [str(int(now)).encode(), str(int((now % 1) * 1_000_000)).encode()]


@command("shutdown", -1, "admin noscript loading stale", kinds="administration")
def _shutdown(ctx: Context, arguments: list[bytes]) -> Reply:
    if len(arguments) > 2 or (
        len(arguments) == 2 and arguments[1].lower() not in (b"save", b"nosave")
    ):
        return SYNTAX
    return Error("ERR Errors trying to SHUTDOWN. Check logs.")


@command("slaveof", 3, "admin noscript stale", kinds="replication")
@command("replicaof", 3, "admin noscript stale", kinds="replication")
def _replicaof(ctx: Context, arguments: list[bytes]) -> Reply:
    host, port = arguments[1], arguments[2]
    if host.lower() == b"no" and port.lower() == b"one":
        ctx.source.master = None
        return OK
    number = parse_int(port)
    if number is None or not 0 <= number <= 65535:
        return Error("ERR Invalid master port")
    ctx.source.master = (_text(host), str(number))
    return OK


@command("role", 1, "noscript loading stale fast", kinds="recon")
def _role(ctx: Context, arguments: list[bytes]) -> Reply:
    if ctx.source.master is None:
        return [b"master", 0, []]
    host, port = ctx.source.master
    return [b"slave", host.encode(), int(port), b"connect", -1]


@command("sync", 1, "readonly admin noscript", kinds="replication")
@command("psync", 3, "readonly admin noscript", kinds="replication")
def _sync(ctx: Context, arguments: list[bytes]) -> Reply:
    return Error("ERR Can't SYNC while not connected with my master")


@command("module", -2, "admin noscript", kinds="administration")
def _module(ctx: Context, arguments: list[bytes]) -> Reply:
    sub = arguments[1].lower()
    if sub == b"list" and len(arguments) == 2:
        return []
    if sub == b"load" and len(arguments) >= 3:
        return Error("ERR Error loading the extension. Please check the server logs.")
    if sub == b"unload" and len(arguments) == 3:
        return Error("ERR Error unloading module: no such module with that name")
    return _subcommand_error("MODULE", arguments)


@command("debug", -2, "admin noscript", kinds="administration")
def _debug(ctx: Context, arguments: list[bytes]) -> Reply:
    sub = arguments[1].lower()
    if sub in (b"sleep", b"set-active-expire") and len(arguments) == 3:
        return OK
    if sub == b"object" and len(arguments) == 3:
        if ctx.keyspace.lookup(ctx.client.db, arguments[2]) is None:
            return NO_KEY
        return Simple("Value at:0x7f1c2a0e8b40 refcount:1 encoding:raw serializedlength:5 lru:0")
    return _subcommand_error("DEBUG", arguments)


@command("slowlog", -2, "admin random", kinds="recon")
def _slowlog(ctx: Context, arguments: list[bytes]) -> Reply:
    sub = arguments[1].lower()
    if sub == b"get" and len(arguments) <= 3:
        return []
    if sub == b"len" and len(arguments) == 2:
        return 0
    if sub == b"reset" and len(arguments) == 2:
        return OK
    return _subcommand_error("SLOWLOG", arguments)


@command("monitor", 1, "admin noscript", kinds="recon")
def _monitor(ctx: Context, arguments: list[bytes]) -> Reply:
    return OK


@command("migrate", -6, "write random", kinds="replication")
def _migrate(ctx: Context, arguments: list[bytes]) -> Reply:
    return Error("IOERR error or timeout connecting to the client")


@command("lolwut", -1, "readonly fast")
def _lolwut(ctx: Context, arguments: list[bytes]) -> Reply:
    return f"Redis ver. {ctx.server.version}\n".encode()


@command("publish", 3, "pubsub loading stale fast")
def _publish(ctx: Context, arguments: list[bytes]) -> Reply:
    return 0


@command("subscribe", -2, "pubsub noscript loading stale", kinds="read")
@command("psubscribe", -2, "pubsub noscript loading stale", kinds="read")
def _subscribe(ctx: Context, arguments: list[bytes]) -> Reply:
    kind = b"psubscribe" if arguments[0].lower() == b"psubscribe" else b"subscribe"
    replies: list[Reply] = []
    for channel in arguments[1:]:
        ctx.client.subscriptions += 1
        replies.append([kind, channel, ctx.client.subscriptions])
    return Many(replies)


@command("unsubscribe", -1, "pubsub noscript loading stale")
@command("punsubscribe", -1, "pubsub noscript loading stale")
def _unsubscribe(ctx: Context, arguments: list[bytes]) -> Reply:
    kind = arguments[0].lower()
    ctx.client.subscriptions = 0
    if len(arguments) == 1:
        return [kind, None, 0]
    return Many([[kind, channel, 0] for channel in arguments[1:]])


# Configuration

_CONFIG_DEFAULTS: tuple[tuple[str, str], ...] = (
    ("dbfilename", "dump.rdb"),
    ("requirepass", ""),
    ("masterauth", ""),
    ("cluster-announce-ip", ""),
    ("unixsocket", ""),
    ("logfile", "/var/log/redis/redis-server.log"),
    ("pidfile", "/var/run/redis/redis-server.pid"),
    ("slave-announce-ip", ""),
    ("replica-announce-ip", ""),
    ("maxmemory", "0"),
    ("proto-max-bulk-len", "536870912"),
    ("client-query-buffer-limit", "1073741824"),
    ("maxmemory-samples", "5"),
    ("lfu-log-factor", "10"),
    ("lfu-decay-time", "1"),
    ("timeout", "0"),
    ("active-defrag-threshold-lower", "10"),
    ("active-defrag-threshold-upper", "100"),
    ("active-defrag-ignore-bytes", "104857600"),
    ("active-defrag-cycle-min", "5"),
    ("active-defrag-cycle-max", "75"),
    ("active-defrag-max-scan-fields", "1000"),
    ("auto-aof-rewrite-percentage", "100"),
    ("auto-aof-rewrite-min-size", "67108864"),
    ("hash-max-ziplist-entries", "512"),
    ("hash-max-ziplist-value", "64"),
    ("stream-node-max-bytes", "4096"),
    ("stream-node-max-entries", "100"),
    ("list-max-ziplist-size", "-2"),
    ("list-compress-depth", "0"),
    ("set-max-intset-entries", "512"),
    ("zset-max-ziplist-entries", "128"),
    ("zset-max-ziplist-value", "64"),
    ("hll-sparse-max-bytes", "3000"),
    ("lua-time-limit", "5000"),
    ("slowlog-log-slower-than", "10000"),
    ("latency-monitor-threshold", "0"),
    ("slowlog-max-len", "128"),
    ("port", "6379"),
    ("cluster-announce-port", "0"),
    ("cluster-announce-bus-port", "0"),
    ("tcp-backlog", "511"),
    ("databases", "16"),
    ("repl-ping-slave-period", "10"),
    ("repl-ping-replica-period", "10"),
    ("repl-timeout", "60"),
    ("repl-backlog-size", "1048576"),
    ("repl-backlog-ttl", "3600"),
    ("maxclients", "10000"),
    ("watchdog-period", "0"),
    ("slave-priority", "100"),
    ("replica-priority", "100"),
    ("slave-announce-port", "0"),
    ("replica-announce-port", "0"),
    ("min-slaves-to-write", "0"),
    ("min-replicas-to-write", "0"),
    ("min-slaves-max-lag", "10"),
    ("min-replicas-max-lag", "10"),
    ("hz", "10"),
    ("cluster-node-timeout", "15000"),
    ("cluster-migration-barrier", "1"),
    ("cluster-slave-validity-factor", "10"),
    ("cluster-replica-validity-factor", "10"),
    ("repl-diskless-sync-delay", "5"),
    ("tcp-keepalive", "300"),
    ("cluster-require-full-coverage", "yes"),
    ("cluster-slave-no-failover", "no"),
    ("cluster-replica-no-failover", "no"),
    ("no-appendfsync-on-rewrite", "no"),
    ("slave-serve-stale-data", "yes"),
    ("replica-serve-stale-data", "yes"),
    ("slave-read-only", "yes"),
    ("replica-read-only", "yes"),
    ("slave-ignore-maxmemory", "yes"),
    ("replica-ignore-maxmemory", "yes"),
    ("stop-writes-on-bgsave-error", "yes"),
    ("daemonize", "yes"),
    ("rdbcompression", "yes"),
    ("rdbchecksum", "yes"),
    ("activerehashing", "yes"),
    ("activedefrag", "no"),
    ("protected-mode", "no"),
    ("repl-disable-tcp-nodelay", "no"),
    ("repl-diskless-sync", "no"),
    ("aof-rewrite-incremental-fsync", "yes"),
    ("rdb-save-incremental-fsync", "yes"),
    ("aof-load-truncated", "yes"),
    ("aof-use-rdb-preamble", "yes"),
    ("lazyfree-lazy-eviction", "no"),
    ("lazyfree-lazy-expire", "no"),
    ("lazyfree-lazy-server-del", "no"),
    ("slave-lazy-flush", "no"),
    ("replica-lazy-flush", "no"),
    ("dynamic-hz", "yes"),
    ("maxmemory-policy", "noeviction"),
    ("loglevel", "notice"),
    ("supervised", "no"),
    ("appendfsync", "everysec"),
    ("syslog-facility", "local0"),
    ("appendonly", "no"),
    ("dir", "/var/lib/redis"),
    ("save", "900 1 300 10 60 10000"),
    (
        "client-output-buffer-limit",
        "normal 0 0 0 slave 268435456 67108864 60 pubsub 33554432 8388608 60",
    ),
    ("unixsocketperm", "0"),
    ("slaveof", ""),
    ("notify-keyspace-events", ""),
    ("bind", "0.0.0.0"),  # noqa: S104 - a reported setting, not a listener
)  # fmt: skip
# Parameters CONFIG SET refuses because they can only be set at startup.
_CONFIG_IMMUTABLE = frozenset(
    {
        "daemonize",
        "pidfile",
        "port",
        "bind",
        "databases",
        "logfile",
        "unixsocket",
        "supervised",
        "syslog-facility",
    }
)


def config_defaults(password: str) -> dict[str, str]:
    config = dict(_CONFIG_DEFAULTS)
    config["requirepass"] = password
    return config


@command("config", -2, "admin noscript loading stale")
def _config(ctx: Context, arguments: list[bytes]) -> Reply:
    sub = arguments[1].lower()
    config = ctx.source.config
    if sub == b"get" and len(arguments) == 3:
        pattern = arguments[2]
        found: list[Reply] = []
        for name, value in config.items():
            if glob_match(pattern, name.encode(), nocase=True):
                found += [name.encode(), value.encode()]
        return found
    if sub == b"set" and len(arguments) == 4:
        name = _text(arguments[2]).lower()
        if name not in config or name in _CONFIG_IMMUTABLE:
            return Error(f"ERR Unsupported CONFIG parameter: {_text(arguments[2])}")
        config[name] = _text(arguments[3])
        return OK
    if sub in (b"resetstat", b"rewrite") and len(arguments) == 2:
        return OK
    if sub == b"help":
        return [b"CONFIG <subcommand> arg arg ... arg. Subcommands are:"]
    return _subcommand_error("CONFIG", arguments)


# Scripting


def _script_sha(script: bytes) -> str:
    return hashlib.sha1(script, usedforsecurity=False).hexdigest()


def lua_escapes(script: bytes) -> list[tuple[str, int]]:
    """Sandbox-escaping globals a script uses, with the line of their first use."""
    stripped = _LUA_SKIPPED.sub(lambda match: b"\n" * match.group(0).count(b"\n"), script[:65_536])
    found: list[tuple[str, int]] = []
    for match in _LUA_NAME.finditer(stripped):
        name = match.group(0).decode("ascii")
        start = match.start()
        if start > 0 and stripped[start - 1 : start] in (b".", b":"):
            continue
        if name in _LUA_ESCAPES and name not in (seen[0] for seen in found):
            found.append((name, stripped.count(b"\n", 0, start) + 1))
    return found


def _run_script(ctx: Context, script: bytes) -> Reply:
    """Answer as Redis does when a script reaches for a missing global; otherwise nil.

    Scripts are never run.
    """
    escapes = lua_escapes(script)
    if not escapes:
        return None
    name, line = escapes[0]
    return Error(
        f"ERR Error running script (call to f_{_script_sha(script)}): @enable_strict_lua:15: "
        f"user_script:{line}: Script attempted to access nonexistent global variable '{name}' "
    )


def _numkeys(arguments: list[bytes]) -> Error | None:
    count = parse_int(arguments[2])
    if count is None:
        return NOT_INTEGER
    if count > len(arguments) - 3:
        return Error("ERR Number of keys can't be greater than number of args")
    if count < 0:
        return Error("ERR Number of keys can't be negative")
    return None


@command("eval", -3, "noscript movablekeys", kinds="execution")
def _eval(ctx: Context, arguments: list[bytes]) -> Reply:
    error = _numkeys(arguments)
    if error is not None:
        return error
    ctx.source.scripts[_script_sha(arguments[1])] = arguments[1]
    return _run_script(ctx, arguments[1])


@command("evalsha", -3, "noscript movablekeys", kinds="execution")
def _evalsha(ctx: Context, arguments: list[bytes]) -> Reply:
    error = _numkeys(arguments)
    if error is not None:
        return error
    script = ctx.source.scripts.get(_text(arguments[1]).lower())
    if script is None:
        return Error("NOSCRIPT No matching script. Please use EVAL.")
    return _run_script(ctx, script)


@command("script", -2, "noscript", kinds="execution")
def _script(ctx: Context, arguments: list[bytes]) -> Reply:
    sub = arguments[1].lower()
    if sub == b"load" and len(arguments) == 3:
        sha = _script_sha(arguments[2])
        ctx.source.scripts[sha] = arguments[2]
        return sha.encode()
    if sub == b"exists" and len(arguments) >= 3:
        return [int(_text(sha).lower() in ctx.source.scripts) for sha in arguments[2:]]
    if sub == b"flush" and len(arguments) == 2:
        ctx.source.scripts.clear()
        return OK
    if sub == b"kill" and len(arguments) == 2:
        return Error("NOTBUSY No scripts in execution right now.")
    return _subcommand_error("SCRIPT", arguments)


# Introspection


@command("command", 0, "random loading stale", kinds="recon")
def _command(ctx: Context, arguments: list[bytes]) -> Reply:
    if len(arguments) == 1:
        return [_describe(spec) for spec in COMMANDS.values()]
    sub = arguments[1].lower()
    if sub == b"count" and len(arguments) == 2:
        return len(COMMANDS)
    if sub == b"info":
        infos: list[Reply] = []
        for name in arguments[2:]:
            spec = COMMANDS.get(_text(name).lower())
            infos.append(_describe(spec) if spec is not None else NULL_ARRAY)
        return infos
    return _subcommand_error("COMMAND", arguments)


def _describe(spec: Command) -> Reply:
    flags: list[Reply] = [Simple(flag) for flag in spec.flags]
    return [spec.name.encode(), spec.arity, flags, spec.first_key, spec.last_key, spec.step]


def _human(size: int) -> str:
    if size < 1024:
        return f"{size}B"
    for unit in ("K", "M", "G"):
        size_f = size / 1024
        if size_f < 1024 or unit == "G":
            return f"{size_f:.2f}{unit}"
        size = int(size_f)
    return f"{size}B"


def _info_sections(ctx: Context, port: int) -> dict[str, list[tuple[str, str]]]:
    server = ctx.server
    now = time.time()
    uptime = int(now - server.started)
    keyspace = ctx.keyspace
    used = 862_784 + keyspace.quota.used
    sections: dict[str, list[tuple[str, str]]] = {
        "server": [
            ("redis_version", server.version),
            ("redis_git_sha1", "00000000"),
            ("redis_git_dirty", "0"),
            ("redis_build_id", "66bd629f924ac924"),
            ("redis_mode", "standalone"),
            ("os", server.os),
            ("arch_bits", "64"),
            ("multiplexing_api", "epoll"),
            ("atomicvar_api", "atomic-builtin"),
            ("gcc_version", "9.2.1"),
            ("process_id", str(server.process_id)),
            ("run_id", server.run_id),
            ("tcp_port", str(port)),
            ("uptime_in_seconds", str(uptime)),
            ("uptime_in_days", str(uptime // 86_400)),
            ("hz", "10"),
            ("configured_hz", "10"),
            ("lru_clock", str(int(now) & 0xFFFFFF)),
            ("executable", "/usr/bin/redis-server"),
            ("config_file", "/etc/redis/redis.conf"),
        ],
        "clients": [
            ("connected_clients", "1"),
            ("client_recent_max_input_buffer", "2"),
            ("client_recent_max_output_buffer", "0"),
            ("blocked_clients", "0"),
        ],
        "memory": [
            ("used_memory", str(used)),
            ("used_memory_human", _human(used)),
            ("used_memory_rss", str(used + 3_141_632)),
            ("used_memory_rss_human", _human(used + 3_141_632)),
            ("used_memory_peak", str(used + 20_544)),
            ("used_memory_peak_human", _human(used + 20_544)),
            ("used_memory_peak_perc", f"{100 * used / (used + 20_544):.2f}%"),
            ("used_memory_overhead", "841326"),
            ("used_memory_startup", "791480"),
            ("used_memory_dataset", str(used - 841_326)),
            ("used_memory_dataset_perc", f"{100 * (used - 841_326) / max(used - 791_480, 1):.2f}%"),
            ("allocator_allocated", str(used + 384_000)),
            ("allocator_active", str(used + 1_256_000)),
            ("allocator_resident", str(used + 3_902_000)),
            ("total_system_memory", "4124098560"),
            ("total_system_memory_human", "3.84G"),
            ("used_memory_lua", "41984"),
            ("used_memory_lua_human", "41.00K"),
            ("used_memory_scripts", "0"),
            ("used_memory_scripts_human", "0B"),
            ("number_of_cached_scripts", str(len(ctx.source.scripts))),
            ("maxmemory", "0"),
            ("maxmemory_human", "0B"),
            ("maxmemory_policy", ctx.source.config.get("maxmemory-policy", "noeviction")),
            ("allocator_frag_ratio", "1.40"),
            ("allocator_frag_bytes", "872448"),
            ("allocator_rss_ratio", "2.11"),
            ("allocator_rss_bytes", "2646016"),
            ("rss_overhead_ratio", "1.04"),
            ("rss_overhead_bytes", "151552"),
            ("mem_fragmentation_ratio", "4.64"),
            ("mem_fragmentation_bytes", "3141632"),
            ("mem_not_counted_for_evict", "0"),
            ("mem_replication_backlog", "0"),
            ("mem_clients_slaves", "0"),
            ("mem_clients_normal", "49694"),
            ("mem_aof_buffer", "0"),
            ("mem_allocator", "jemalloc-5.2.1"),
            ("active_defrag_running", "0"),
            ("lazyfree_pending_objects", "0"),
        ],
        "persistence": [
            ("loading", "0"),
            ("rdb_changes_since_last_save", str(ctx.source.changes)),
            ("rdb_bgsave_in_progress", "0"),
            ("rdb_last_save_time", str(ctx.source.last_save)),
            ("rdb_last_bgsave_status", "ok"),
            ("rdb_last_bgsave_time_sec", "0"),
            ("rdb_current_bgsave_time_sec", "-1"),
            ("rdb_last_cow_size", "438272"),
            ("aof_enabled", "0"),
            ("aof_rewrite_in_progress", "0"),
            ("aof_rewrite_scheduled", "0"),
            ("aof_last_rewrite_time_sec", "-1"),
            ("aof_current_rewrite_time_sec", "-1"),
            ("aof_last_bgrewrite_status", "ok"),
            ("aof_last_write_status", "ok"),
            ("aof_last_cow_size", "0"),
        ],
        "stats": [
            ("total_connections_received", str(server.connections_received)),
            ("total_commands_processed", str(server.commands_processed)),
            ("instantaneous_ops_per_sec", "0"),
            ("total_net_input_bytes", str(server.commands_processed * 37)),
            ("total_net_output_bytes", str(server.commands_processed * 412)),
            ("instantaneous_input_kbps", "0.00"),
            ("instantaneous_output_kbps", "0.00"),
            ("rejected_connections", "0"),
            ("sync_full", "0"),
            ("sync_partial_ok", "0"),
            ("sync_partial_err", "0"),
            ("expired_keys", "0"),
            ("expired_stale_perc", "0.00"),
            ("expired_time_cap_reached_count", "0"),
            ("evicted_keys", "0"),
            ("keyspace_hits", "0"),
            ("keyspace_misses", "0"),
            ("pubsub_channels", "0"),
            ("pubsub_patterns", "0"),
            ("latest_fork_usec", "412"),
            ("migrate_cached_sockets", "0"),
            ("slave_expires_tracked_keys", "0"),
            ("active_defrag_hits", "0"),
            ("active_defrag_misses", "0"),
            ("active_defrag_key_hits", "0"),
            ("active_defrag_key_misses", "0"),
        ],
        "replication": _replication(ctx),
        "cpu": [
            ("used_cpu_sys", f"{uptime * 0.00093:.6f}"),
            ("used_cpu_user", f"{uptime * 0.00087:.6f}"),
            ("used_cpu_sys_children", "0.000000"),
            ("used_cpu_user_children", "0.000000"),
        ],
        "cluster": [("cluster_enabled", "0")],
        "keyspace": [],
    }
    for index in range(DATABASES):
        keys = keyspace.keys(index)
        if keys:
            expires = sum(
                1
                for key in keys
                if (entry := keyspace.lookup(index, key)) is not None and entry.expires_at
            )
            sections["keyspace"].append(
                (f"db{index}", f"keys={len(keys)},expires={expires},avg_ttl=0")
            )
    return sections


def _replication(ctx: Context) -> list[tuple[str, str]]:
    if ctx.source.master is None:
        return [
            ("role", "master"),
            ("connected_slaves", "0"),
            ("master_replid", ctx.server.replication_id),
            ("master_replid2", "0" * 40),
            ("master_repl_offset", "0"),
            ("second_repl_offset", "-1"),
            ("repl_backlog_active", "0"),
            ("repl_backlog_size", "1048576"),
            ("repl_backlog_first_byte_offset", "0"),
            ("repl_backlog_histlen", "0"),
        ]
    host, port = ctx.source.master
    return [
        ("role", "slave"),
        ("master_host", host),
        ("master_port", port),
        ("master_link_status", "down"),
        ("master_last_io_seconds_ago", "-1"),
        ("master_sync_in_progress", "0"),
        ("slave_repl_offset", "1"),
        ("master_link_down_since_seconds", str(int(time.time() - ctx.server.started))),
        ("slave_priority", "100"),
        ("slave_read_only", "1"),
        ("connected_slaves", "0"),
        ("master_replid", ctx.server.replication_id),
        ("master_replid2", "0" * 40),
        ("master_repl_offset", "0"),
        ("second_repl_offset", "-1"),
        ("repl_backlog_active", "0"),
        ("repl_backlog_size", "1048576"),
        ("repl_backlog_first_byte_offset", "0"),
        ("repl_backlog_histlen", "0"),
    ]


def info_text(ctx: Context, section: str | None, port: int) -> bytes:
    sections = _info_sections(ctx, port)
    if section in (None, "default", "all", "everything"):
        chosen = list(sections)
    elif section in sections:
        chosen = [section]
    else:
        return b""
    blocks = []
    for name in chosen:
        lines = [f"# {name.capitalize()}"] + [f"{key}:{value}" for key, value in sections[name]]
        blocks.append("\r\n".join(lines) + "\r\n")
    return "\r\n".join(blocks).encode()


@command("info", -1, "random loading stale", kinds="recon")
def _info(ctx: Context, arguments: list[bytes]) -> Reply:
    if len(arguments) > 2:
        return SYNTAX
    section = _text(arguments[1]).lower() if len(arguments) == 2 else None
    return info_text(ctx, section, ctx.port)


# Transactions


@command("multi", 1, "noscript fast")
def _multi(ctx: Context, arguments: list[bytes]) -> Reply:
    if ctx.client.transaction is not None:
        return Error("ERR MULTI calls can not be nested")
    ctx.client.transaction = []
    ctx.client.transaction_failed = False
    return OK


@command("discard", 1, "noscript fast")
def _discard(ctx: Context, arguments: list[bytes]) -> Reply:
    if ctx.client.transaction is None:
        return Error("ERR DISCARD without MULTI")
    ctx.client.transaction = None
    return OK


@command("watch", -2, "noscript fast", (1, -1, 1))
def _watch(ctx: Context, arguments: list[bytes]) -> Reply:
    if ctx.client.transaction is not None:
        return Error("ERR WATCH inside MULTI is not allowed")
    return OK


@command("unwatch", 1, "noscript fast")
def _unwatch(ctx: Context, arguments: list[bytes]) -> Reply:
    return OK


@command("exec", 1, "noscript skip_monitor")
def _exec(ctx: Context, arguments: list[bytes]) -> Reply:
    queued = ctx.client.transaction
    if queued is None:
        return Error("ERR EXEC without MULTI")
    ctx.client.transaction = None
    if ctx.client.transaction_failed:
        return Error("EXECABORT Transaction discarded because of previous errors.")
    results: list[Reply] = []
    for queued_arguments in queued:
        spec = COMMANDS[_text(queued_arguments[0]).lower()]
        results.append(spec.handler(ctx, queued_arguments))
    return results


@command("auth", 2, "noscript loading stale fast")
def _auth(ctx: Context, arguments: list[bytes]) -> Reply:
    if not ctx.requires_password:
        return Error("ERR Client sent AUTH, but no password is set")
    if ctx.check_password("default", _text(arguments[1])):
        ctx.client.authenticated = True
        return OK
    ctx.client.authenticated = False
    return Error("ERR invalid password")


# Classification


def _payload_values(ctx: Context) -> list[bytes]:
    """The values with several lines, which is what makes a dump work as another file."""
    values: list[bytes] = []
    for key in ctx.keyspace.keys(ctx.client.db):
        entry = ctx.keyspace.lookup(ctx.client.db, key)
        if entry is not None and isinstance(entry.value, bytes) and b"\n" in entry.value:
            values.append(entry.value)
    return values


def classify(ctx: Context, name: str, arguments: list[bytes]) -> Classification:
    """Tags, findings and enumerations for one command, judged before it runs."""
    result = Classification()
    spec = COMMANDS.get(name)
    if spec is not None:
        result.tag(*spec.kinds)
    sub = arguments[1].lower() if len(arguments) > 1 else b""
    if name in ("keys", "scan"):
        result.enumerations.append(
            Enumeration(
                "redis-key-enumeration", "Listing of the keys in a database", render_args(arguments)
            )
        )
    elif name == "client" and sub == b"list":
        result.tag("recon")
    elif name == "info":
        result.enumerations.append(
            Enumeration(
                "redis-server-information", "Request for server details", render_args(arguments)
            )
        )
    elif name == "config":
        if sub == b"get":
            result.tag("recon")
            result.enumerations.append(
                Enumeration(
                    "redis-config-enumeration",
                    "Reading of the server configuration",
                    render_args(arguments),
                )
            )
        elif sub == b"set" and len(arguments) == 4:
            result.tag("configuration")
            _classify_config_set(arguments[2].lower(), arguments[3], result)
        elif sub in (b"rewrite", b"resetstat"):
            result.tag("configuration")
    elif name in ("save", "bgsave"):
        config = ctx.source.config
        target = f"{config.get('dir', '').rstrip('/')}/{config.get('dbfilename', '')}"
        if config.get("dir") != "/var/lib/redis" or config.get("dbfilename") != "dump.rdb":
            result.tag("file-access")
            values = _payload_values(ctx)
            payload = "\n".join(_text(value).strip() for value in values)
            result.findings.append(
                Finding(
                    "redis-file-write",
                    "file_write",
                    "Database dump written to a file chosen by the client, used to plant "
                    "cron jobs, SSH keys or web shells",
                    "high"
                    if _sensitive(config.get("dir", ""), config.get("dbfilename", ""))
                    else "medium",
                    f"{target}\n{payload}" if payload else target,
                )
            )
            result.files.append((target, b"\n".join(values)))
    elif name in ("slaveof", "replicaof") and len(arguments) == 3 and arguments[1].lower() != b"no":
        result.findings.append(
            Finding(
                "redis-rogue-replication",
                "code_execution",
                "Replication from a server chosen by the client, used to load a malicious module",
                "high",
                f"{_text(arguments[1])}:{_text(arguments[2])}",
            )
        )
    elif name == "module" and sub == b"load" and len(arguments) >= 3:
        result.tag("execution")
        result.findings.append(
            Finding(
                "redis-module-load",
                "code_execution",
                "Loading of a server module",
                "high",
                render_args(arguments),
            )
        )
    elif name in ("eval", "script") and len(arguments) >= 2:
        script = arguments[1] if name == "eval" else (arguments[2] if len(arguments) > 2 else b"")
        if lua_escapes(script):
            result.findings.append(
                Finding(
                    "redis-lua-sandbox-escape",
                    "code_execution",
                    "Lua script that tries to leave the sandbox (CVE-2022-0543)",
                    "high",
                    _text(script),
                )
            )
    elif name == "migrate":
        result.findings.append(
            Finding(
                "redis-migrate",
                "data_exfiltration",
                "Transfer of keys to another server",
                "medium",
                render_args(arguments),
            )
        )
    if spec is not None and "write" in spec.kinds and name not in ("del", "unlink"):
        texts = [_text(argument) for argument in arguments[2:]]
        ransom = _ransom(texts, "argument")
        if ransom is not None:
            result.findings.append(ransom)
    return result


def _sensitive(directory: str, filename: str) -> bool:
    return bool(_SENSITIVE_DIRECTORY.search(directory) or _SENSITIVE_FILENAME.match(filename))


def _classify_config_set(parameter: bytes, value: bytes, result: Classification) -> None:
    text = _text(value)
    if parameter == b"dir":
        result.tag("file-access")
        result.findings.append(
            Finding(
                "redis-config-dir",
                "file_write",
                "Change of the directory database dumps are written to",
                "high" if _SENSITIVE_DIRECTORY.search(text) else "medium",
                text,
            )
        )
    elif parameter == b"dbfilename":
        result.tag("file-access")
        result.findings.append(
            Finding(
                "redis-config-dbfilename",
                "file_write",
                "Change of the file name database dumps are written to",
                "high" if _SENSITIVE_FILENAME.match(text) else "medium",
                text,
            )
        )
    elif parameter in (b"requirepass", b"masterauth"):
        result.tag("administration")
    elif parameter in (b"slave-read-only", b"replica-read-only", b"protected-mode"):
        result.findings.append(
            Finding(
                "redis-config-protection",
                "configuration_tampering",
                "Change of a setting that protects the server",
                "medium",
                f"{_text(parameter)} {text}",
            )
        )


def render_args(arguments: list[bytes]) -> str:
    return render_command(arguments)


# Dispatch

_SUBCOMMAND_COMMANDS = frozenset(
    {"client", "config", "command", "debug", "module", "object", "script", "slowlog", "memory"}
)
_TRANSACTION_CONTROL = frozenset({"exec", "discard", "multi", "watch"})
_UNKNOWN_ARGUMENTS_LIMIT = 128


def operation_name(arguments: list[bytes]) -> str:
    """The command name, with the subcommand of container commands such as ``CONFIG``."""
    name = _text(arguments[0]).upper()
    if (
        name.lower() in _SUBCOMMAND_COMMANDS
        and len(arguments) > 1
        and arguments[1].isalpha()
        and len(arguments[1]) <= 32
    ):
        return f"{name} {_text(arguments[1]).upper()}"
    return name[:64]


def _unknown(arguments: list[bytes]) -> Error:
    # As Redis 5: each argument is cut so that the list stays within 128 bytes.
    listed = b""
    for argument in arguments[1:]:
        if len(listed) >= _UNKNOWN_ARGUMENTS_LIMIT:
            break
        listed += b"`" + argument[: _UNKNOWN_ARGUMENTS_LIMIT - len(listed)] + b"`, "
    return Error(
        f"ERR unknown command `{_text(arguments[0])}`, with args beginning with: {_text(listed)}"
    )


def run(ctx: Context, arguments: list[bytes]) -> Outcome:
    """Run one command as Redis 5 would, and say what it tried to do."""
    name = _text(arguments[0]).lower()
    operation = operation_name(arguments)
    spec = COMMANDS.get(name)
    transaction = ctx.client.transaction
    failure: Error | None = None
    if spec is None:
        failure = _unknown(arguments)
    elif (spec.arity > 0 and len(arguments) != spec.arity) or len(arguments) < -spec.arity:
        failure = Error(f"ERR wrong number of arguments for '{spec.name}' command")
    elif ctx.requires_password and not ctx.client.authenticated and name != "auth":
        failure = Error("NOAUTH Authentication required.")
    if failure is not None or spec is None:
        if transaction is not None:
            ctx.client.transaction_failed = True
        return Outcome(failure or _unknown(arguments), operation, Classification())
    ctx.server.commands_processed += 1
    if name == "auth":
        reply = spec.handler(ctx, arguments)
        password = _text(arguments[1])
        return Outcome(reply, operation, Classification(), credentials=("default", password))
    classification = classify(ctx, name, arguments)
    if transaction is not None and name not in _TRANSACTION_CONTROL:
        transaction.append(list(arguments))
        return Outcome(QUEUED, operation, classification)
    return Outcome(spec.handler(ctx, arguments), operation, classification)
