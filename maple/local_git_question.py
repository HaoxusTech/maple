"""Build a complete Slack-native review question for one small Git proposal."""

import unicodedata

from .local_git_proposal import _capture
from .slack_presentation import modal_sections


QUESTION_ID = 'maple_local_git_review'
QUESTION_HEADER = 'Review proposed Git change'
OPTIONS = [
    {'label': 'APPROVE', 'description': 'Approve this exact change'},
    {'label': 'REJECT', 'description': 'Do not merge this change'},
]


class GitReviewTooLarge(ValueError):
    """The complete review cannot be displayed in the current Slack form."""


def matches_review_question(actual, expected):
    """Match exact Git content while allowing Codex's safe native defaults."""
    if not isinstance(actual, dict) or not isinstance(expected, dict):
        return False
    flags = {'isOther', 'isSecret', 'multiSelect'}
    if (set(actual) - set(expected) - flags
            or any(key in actual and type(actual[key]) is not bool for key in flags)
            or actual.get('isSecret', False) or actual.get('multiSelect', False)):
        return False
    return {key: value for key, value in actual.items() if key not in flags} == expected


def review_question(review, *, proposal_ref, base, candidate):
    """Return the exact commit and diff, or refuse rather than hide any content.

    The trusted caller checks permissions and governs disclosure. Restrict this
    Slack form to a single non-merge commit whose complete metadata and diff fit
    in the modal; larger or multi-commit reviews need another transport.
    """
    review._validate(proposal_ref, base, candidate)
    return review_question_from_objects(review, repository=review.name, proposal_ref=proposal_ref,
                                        base=base, candidate=candidate)


def review_question_from_objects(repo, *, repository, proposal_ref, base, candidate):
    """Reconstruct the exact question from already authenticated Git object IDs."""
    parents = repo._git('rev-list', '--parents', '-n', '1', candidate)[1].decode('ascii').split()
    if parents != [candidate, base]:
        raise ValueError('Slack review requires a single non-merge commit on the current base')
    stats = repo._git('diff', '--no-ext-diff', '--no-textconv', '--no-renames', '--numstat', '-z',
                        base, candidate, '--', limit=512 * 1024)[1]
    if stats and not stats.endswith(b'\0'):
        raise ValueError('Git diff statistics are incomplete')
    for item in stats.split(b'\0'):
        if not item:
            continue
        fields = item.split(b'\t', 2)
        if len(fields) != 3 or not fields[0].isdigit() or not fields[1].isdigit() or not fields[2]:
            raise ValueError('The complete Git diff is unavailable for Slack review')
    _, files = _capture(repo, base, candidate)
    commit = next(item.content for item in files if item.path == '/local-git/commit/' + candidate)
    diff = next(item.content for item in files if item.path == '/local-git/diff')
    body = ('Repository: ' + repository + '\nBranch: ' + proposal_ref + '\nBase: ' + base +
            '\nCandidate: ' + candidate + '\n\nCommit:\n' + commit.decode('utf-8') +
            '\nDiff:\n' + diff.decode('utf-8') +
            '\nEnter APPROVE or REJECT for this exact change.')
    if any(unicodedata.category(char).startswith('C') and char not in ('\n', '\t') for char in body):
        raise ValueError('The complete Git review contains unsupported display controls')
    section = QUESTION_HEADER + '\n' + body + ''.join('\n- ' + option['label'] + ': ' + option['description']
                                                       for option in OPTIONS)
    try:
        modal_sections(section)
    except ValueError:
        raise GitReviewTooLarge('The complete Git review does not fit in a Slack modal') from None
    return {'id': QUESTION_ID, 'header': QUESTION_HEADER, 'question': body, 'options': OPTIONS}, files
