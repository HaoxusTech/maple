"""Input bounds shared by the model bridge and trusted ingress."""

MAX_REQUEST_BYTES = 2 * 1024 * 1024
MAX_JUSTIFICATION_BYTES = 8192

REQUEST_TOO_LARGE_MESSAGE = (
    f'Maple cannot send a model request larger than {MAX_REQUEST_BYTES} bytes. '
    'Use native context compaction or reduce the input before continuing. '
    'Check whether earlier actions completed before retrying.'
)
