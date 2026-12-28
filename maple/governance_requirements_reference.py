"""Compact binding for a verified complete governance requirements snapshot."""

from dataclasses import dataclass
import hashlib
import json
import re

from .governance_requirements_evidence import ACCOUNT_REVIEW, DELEGATED_REVIEW, ApprovedRequirements
from .governance_requirements_snapshot import RequirementsSnapshot, _manifest
from .local_requirements_identity import VerifiedLocalRequirements


@dataclass(frozen=True)
class RequirementsReference:
    approval: ApprovedRequirements | VerifiedLocalRequirements
    manifest_sha256: str

    def __post_init__(self):
        _manifest(self.approval)
        if not isinstance(self.manifest_sha256,str) or not re.fullmatch(r'[0-9a-f]{64}',self.manifest_sha256):
            raise ValueError('A complete requirements manifest is required')

    @property
    def revision(self): return self.approval.revision

    def value(self):
        a=self.approval
        if isinstance(a,VerifiedLocalRequirements):
            return {**a.value(),'manifest_sha256':self.manifest_sha256}
        result={'repository_id':a.repository_id,'branch':a.branch,'revision':a.revision,'tree':a.tree,
                'reviewed_head':a.reviewed_head,'pull_number':a.pull_number,'reviewers':list(a.reviewers),
                'manifest_sha256':self.manifest_sha256}
        if a.review_provenance==DELEGATED_REVIEW: result['review_provenance']=DELEGATED_REVIEW
        return result

    def digest(self):
        raw=json.dumps(self.value(),ensure_ascii=True,allow_nan=False,sort_keys=True,separators=(',',':')).encode()
        return hashlib.sha256(b'maple-requirements-reference-v1\0'+raw).hexdigest()

    @classmethod
    def from_value(cls,value):
        if isinstance(value,dict) and value.get('backend')=='local-git-v1':
            if 'manifest_sha256' not in value: raise ValueError('Invalid requirements reference')
            identity={key:item for key,item in value.items() if key!='manifest_sha256'}
            return cls(VerifiedLocalRequirements.from_value(identity),value['manifest_sha256'])
        fields={'repository_id','branch','revision','tree','reviewed_head','pull_number','reviewers','manifest_sha256'}
        if (not isinstance(value,dict) or set(value) not in (fields,fields|{'review_provenance'})
                or not isinstance(value['reviewers'],list)
                or ('review_provenance' in value and value['review_provenance']!=DELEGATED_REVIEW)):
            raise ValueError('Invalid requirements reference')
        approved=ApprovedRequirements(value['repository_id'],value['branch'],value['revision'],value['tree'],
                                      value['reviewed_head'],value['pull_number'],tuple(value['reviewers']),
                                      value.get('review_provenance',ACCOUNT_REVIEW))
        return cls(approved,value['manifest_sha256'])

    @classmethod
    def from_snapshot(cls,snapshot):
        if not isinstance(snapshot,RequirementsSnapshot) or not snapshot.files:
            raise ValueError('A captured requirements snapshot is required')
        return cls(snapshot.approval,snapshot.manifest_sha256)
