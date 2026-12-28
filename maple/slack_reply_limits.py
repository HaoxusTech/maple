"""Shared local bounds for one Slack post attempt and channel pacing."""

HTTP_TIMEOUT_SECONDS = 30
CHANNEL_SPACING_SECONDS = 1
# Slack chat.update rejected a 4,001-byte UTF-8 update in the live deployment.
UPDATE_TEXT_BYTE_LIMIT = 4000
