"""Settings accepted by the POP3 honeypot."""

from pydantic import Field

from honeypot.deception.mail.mailbox import MailboxSettings


class POP3Settings(MailboxSettings):
    banner: str = Field(default="Dovecot ready.", min_length=1, max_length=200)
    """Text after ``+OK`` in the greeting."""
