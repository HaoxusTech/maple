"""Validate the pinned native gh CLI's repository-scoped PR lookups.

These exact documents are an enabling step for multi-request native gh PR
commands. Arbitrary GraphQL and other CLI versions are not enabled.
"""

import json


REPOSITORY_INFO = '''
\tfragment repo on Repository {
\t\tid
\t\tname
\t\towner { login }
\t\thasIssuesEnabled
\t\tdescription
\t\thasWikiEnabled
\t\tviewerPermission
\t\tdefaultBranchRef {
\t\t\tname
\t\t}
\t}

\tquery RepositoryInfo($owner: String!, $name: String!) {
\t\trepository(owner: $owner, name: $name) {
\t\t\t...repo
\t\t\tparent {
\t\t\t\t...repo
\t\t\t}
\t\t\tmergeCommitAllowed
\t\t\trebaseMergeAllowed
\t\t\tsquashMergeAllowed
\t\t}
\t}'''

# gh 2.103.3 requests two additional fields. Keep the exact document
# used by the pinned 2.45.0 fixture and retained publication evidence.
REPOSITORY_INFO_2103 = REPOSITORY_INFO.replace(
    "\t\tid\n", "\t\tid\n\t\tdatabaseId\n"
).replace("\t\towner { login }\n", "\t\towner { login }\n\t\tsshUrl\n")
REPOSITORY_LOOKUPS = (REPOSITORY_INFO, REPOSITORY_INFO_2103)

PULL_REQUEST_FOR_BRANCH = '''
\tquery PullRequestForBranch($owner: String!, $repo: String!, $headRefName: String!, $states: [PullRequestState!]) {
\t\trepository(owner: $owner, name: $repo) {
\t\t\tpullRequests(headRefName: $headRefName, states: $states, first: 30, orderBy: { field: CREATED_AT, direction: DESC }) {
\t\t\t\tnodes {url,id,number,state,baseRefName,headRefName,isCrossRepository,headRepositoryOwner{id,login,...on User{name}}}
\t\t\t}
\t\t\tdefaultBranchRef { name }
\t\t}
\t}'''

PULL_REQUEST_BY_NUMBER = '''
\tquery PullRequestByNumber($owner: String!, $repo: String!, $pr_number: Int!) {
\t\trepository(owner: $owner, name: $repo) {
\t\t\tpullRequest(number: $pr_number) {id,number}
\t\t}
\t}'''

PULL_REQUEST_REVIEW_ADD = ('mutation PullRequestReviewAdd($input:AddPullRequestReviewInput!)'
                           '{addPullRequestReview(input:$input){clientMutationId}}')

PULL_REQUEST_CREATE = '''
\t\tmutation PullRequestCreate($input: CreatePullRequestInput!) {
\t\t\tcreatePullRequest(input: $input) {
\t\t\t\tpullRequest {
\t\t\t\t\tid
\t\t\t\t\turl
\t\t\t\t}
\t\t\t}
\t}'''


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate GraphQL JSON key')
        result[key] = value
    return result


def _invalid_constant(_):
    raise ValueError('Invalid GraphQL JSON constant')


def _branch(value):
    if not isinstance(value, str) or not 1 <= len(value.encode('utf-8')) <= 255:
        return False
    return (not any(ord(c) < 33 or ord(c) == 127 or c in '~^:?*[\\' for c in value)
            and not any(part in ('', '.', '..') or part.startswith('.') or part.endswith('.lock')
                        for part in value.split('/'))
            and not value.endswith('.') and '..' not in value and '@{' not in value and value != '@')


def _request(body):
    if not isinstance(body, bytes) or len(body) > 1024 * 1024:
        raise ValueError('Invalid GraphQL request')
    request = json.loads(body.decode('utf-8'), object_pairs_hook=_unique,
                         parse_constant=_invalid_constant)
    if (not isinstance(request, dict) or set(request) != {'query', 'variables'}
            or not isinstance(request['variables'], dict)):
        raise ValueError('Invalid GraphQL request')
    return request['query'], request['variables']


def validate_lookup(body, *, owner, repository):
    """Refuse all but the exact known read queries for this repository."""
    try:
        query, variables = _request(body)
        if query in REPOSITORY_LOOKUPS:
            valid = variables == {'owner': owner, 'name': repository}
        elif query == PULL_REQUEST_BY_NUMBER:
            number = variables.get('pr_number')
            valid = (set(variables) == {'owner', 'repo', 'pr_number'}
                     and variables['owner'] == owner and variables['repo'] == repository
                     and type(number) is int and 1 <= number <= 2147483647)
        elif query == PULL_REQUEST_FOR_BRANCH:
            valid = (set(variables) == {'owner', 'repo', 'headRefName', 'states'}
                     and variables['owner'] == owner and variables['repo'] == repository
                     and variables['states'] == ['OPEN'] and _branch(variables['headRefName']))
        else:
            valid = False
        if not valid:
            raise ValueError('Unsupported GraphQL lookup')
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise ValueError('Unsupported GraphQL lookup') from None


def validate_review(body):
    """Return the requested review input only for the pinned gh mutation."""
    try:
        query, variables = _request(body)
        if query != PULL_REQUEST_REVIEW_ADD or set(variables) != {'input'}:
            raise ValueError('Unsupported GraphQL mutation')
        review = variables['input']
        if (not isinstance(review, dict) or not {'pullRequestId', 'event'} <= set(review)
                or set(review) - {'pullRequestId', 'event', 'body'}
                or not isinstance(review['pullRequestId'], str)
                or not 1 <= len(review['pullRequestId']) <= 256
                or any(c not in 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_=-'
                       for c in review['pullRequestId'])
                or review['event'] not in ('APPROVE', 'COMMENT', 'REQUEST_CHANGES')
                or 'body' in review and (not isinstance(review['body'], str)
                    or len(review['body'].encode('utf-8')) > 65536 or '\x00' in review['body'])):
            raise ValueError('Invalid PR review')
        return review
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise ValueError('Unsupported GraphQL review') from None


def validate_create(body):
    """Return the PR creation input for the exact pinned gh mutation."""
    try:
        query, variables = _request(body)
        if query != PULL_REQUEST_CREATE or set(variables) != {'input'}:
            raise ValueError('Unsupported GraphQL mutation')
        value=variables['input']
        required={'repositoryId','headRefName','baseRefName','title','body','draft','maintainerCanModify'}
        if (not isinstance(value,dict) or set(value)!=required
                or not isinstance(value['repositoryId'],str) or not 1<=len(value['repositoryId'])<=256
                or any(c not in 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_=-'
                       for c in value['repositoryId'])
                or not _branch(value['headRefName']) or not _branch(value['baseRefName'])
                or value['headRefName']==value['baseRefName']
                or not isinstance(value['title'],str) or not value['title'].strip()
                or len(value['title'].encode('utf-8'))>1024 or '\x00' in value['title']
                or not isinstance(value['body'],str) or len(value['body'].encode('utf-8'))>65536
                or '\x00' in value['body'] or type(value['draft']) is not bool
                or type(value['maintainerCanModify']) is not bool):
            raise ValueError('Invalid PR creation')
        return value
    except (ValueError,TypeError,UnicodeError,RecursionError):
        raise ValueError('Unsupported GraphQL PR creation') from None
