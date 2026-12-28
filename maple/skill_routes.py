"""Stable identifiers for configured skill-repository routes."""

import hashlib
import json
import os
from pathlib import Path

from .github_repository import _NAME


def skill_route_name(owner, repository):
    if (not isinstance(owner, str) or not _NAME.fullmatch(owner)
            or not isinstance(repository, str) or not _NAME.fullmatch(repository)):
        raise ValueError('A valid skill repository identity is required')
    identity = (owner.casefold() + '/' + repository.casefold()).encode('ascii')
    return 'skills-' + hashlib.sha256(identity).hexdigest()[:16]


def parse_skill_routes(raw):
    """Validate the non-secret repository-to-socket map supplied by the host."""
    if not isinstance(raw,str) or len(raw)>65536:
        raise ValueError('Invalid skill routes')
    def unique(pairs):
        value={}
        for key,item in pairs:
            if key in value: raise ValueError('Duplicate skill route')
            value[key]=item
        return value
    try:
        data=json.loads(raw,object_pairs_hook=unique)
        if not isinstance(data,dict) or not data: raise ValueError('Invalid skill routes')
        result={}
        for identity,socket in data.items():
            if not isinstance(identity,str) or identity.count('/')!=1: raise ValueError('Invalid repository')
            owner,repository=identity.split('/')
            skill_route_name(owner,repository)
            if (identity!=identity.casefold() or not isinstance(socket,str) or '\0' in socket
                    or not Path(socket).is_absolute() or '..' in Path(socket).parts
                    or len(os.fsencode(socket))>=108):
                raise ValueError('Invalid skill route')
            result[identity]=socket
        if len(set(result.values()))!=len(result): raise ValueError('Skill routes share a socket')
        return result
    except (TypeError,ValueError,RecursionError):
        raise ValueError('Invalid skill routes') from None


def skill_socket(raw, owner, repository):
    skill_route_name(owner,repository)
    return parse_skill_routes(raw).get(owner.casefold()+'/'+repository.casefold())
