"""Import asyncssh without the deprecation warnings it triggers.

Importing asyncssh loads DSA support from ``cryptography``, which warns that DSA is
deprecated. The honeypot never offers DSA keys, so the warning is suppressed here,
once, and every other module imports asyncssh from this one.
"""

import warnings

with warnings.catch_warnings():
    warnings.filterwarnings("ignore", message=r".*DSA.*deprecated", category=Warning)
    import asyncssh
    from asyncssh.sftp import SFTPServerHandler

__all__ = ["SFTPServerHandler", "asyncssh"]
