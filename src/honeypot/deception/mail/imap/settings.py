"""Settings accepted by the IMAP honeypot."""

from pydantic import Field

from honeypot.deception.mail.mailbox import MailboxSettings


class IMAPSettings(MailboxSettings):
    banner: str = Field(default="Dovecot ready.", min_length=1, max_length=200)
    """Text after ``* OK`` and the capabilities in the greeting."""
