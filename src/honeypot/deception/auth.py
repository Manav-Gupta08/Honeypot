"""Login policy shared by the remote access honeypots.

A policy is an ordered list of credential rules. The first rule that matches a
username and password decides whether the login is accepted. When no rule
matches, the login is refused. With no allow rule at all, every login fails and the
honeypot only records credentials.
"""

from pydantic import Field

from honeypot.config.models import StrictModel

WILDCARD = "*"


class CredentialRule(StrictModel):
    username: str = Field(min_length=1, max_length=128)
    """An exact username, or ``*`` for any username."""
    password: str = Field(default=WILDCARD, max_length=256)
    """An exact password, or ``*`` for any password."""
    allow: bool = True

    def matches(self, username: str, password: str) -> bool:
        return (self.username in (WILDCARD, username)) and (self.password in (WILDCARD, password))


DEFAULT_CREDENTIALS: tuple[CredentialRule, ...] = (
    CredentialRule(username="root", password="", allow=False),
    CredentialRule(username="root", password=WILDCARD, allow=True),
)


def is_allowed(rules: tuple[CredentialRule, ...], username: str, password: str) -> bool:
    """Return whether the first matching rule allows the login."""
    for rule in rules:
        if rule.matches(username, password):
            return rule.allow
    return False


def accepts_logins(rules: tuple[CredentialRule, ...]) -> bool:
    """Return whether any login can succeed under the rules."""
    return any(rule.allow for rule in rules)
