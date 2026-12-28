"""Checks for strict human-review evidence; all identities are fixtures."""

from copy import deepcopy
import unittest

from maple.rules_evidence import RulesUnapproved, validate_review


def evidence():
    revision, head, base = "a" * 40, "b" * 40, "c" * 40
    return dict(repository_id=10, branch="main", revision=revision, human_reviewers=frozenset({1}),
                branch_record={"name": "main", "commit": {"id": revision}},
                pull={"number": 5, "state": "closed", "merged": True, "merge_commit_sha": revision,
                      "base": {"ref": "main", "repo": {"id": 10}}, "head": {"sha": head},
                      "user": {"id": 2}, "merged_by": {"id": 1, "type": "User"},
                      "merged_at": "2026-11-02T11:00:01Z"},
                merge_commit={"sha": revision, "parents": [{"sha": base}, {"sha": head}]},
                reviews=[{"id": 20, "user": {"id": 1, "type": "User"}, "state": "APPROVED",
                          "dismissed": False, "stale": False, "commit_id": head,
                          "submitted_at": "2026-11-02T11:00:00Z"}], reviews_complete=True)


class RulesEvidenceTest(unittest.TestCase):
    def test_accepts_only_a_reviewed_exact_merge(self):
        facts = evidence()
        result = validate_review(**facts)
        self.assertEqual((result.revision, result.pull_number, result.reviewed_head, result.reviewer_id, result.review_id),
                         ("a" * 40, 5, "b" * 40, 1, 20))

    def test_unapproved_or_untrusted_configuration_is_rejected(self):
        variants = []
        for field, value in (("reviews_complete", False), ("reviews", []), ("human_reviewers", frozenset()),
                             ("human_reviewers", frozenset({True})), ("repository_id", True),
                             ("revision", "short")):
            variant = evidence()
            variant[field] = value
            variants.append(variant)
        for variant in variants:
            with self.subTest(variant=variant), self.assertRaises(RulesUnapproved):
                validate_review(**variant)

    def test_wrong_branch_merge_author_or_head_is_rejected(self):
        changes = (
            ("branch_record", lambda value: value["commit"].update(id="d" * 40)),
            ("pull", lambda value: value.update(merged=False)),
            ("pull", lambda value: value.update(state="open")),
            ("pull", lambda value: value.update(merge_commit_sha="d" * 40)),
            ("pull", lambda value: value["base"].update(ref="other")),
            ("pull", lambda value: value["base"]["repo"].update(id=True)),
            ("pull", lambda value: value["user"].update(id=1)),
            ("pull", lambda value: value["merged_by"].update(id=True)),
            ("pull", lambda value: value["merged_by"].update(type="Bot")),
            ("merge_commit", lambda value: value["parents"][1].update(sha="d" * 40)),
            ("merge_commit", lambda value: value["parents"].pop()),
        )
        for field, change in changes:
            variant = evidence()
            change(variant[field])
            with self.subTest(field=field, variant=variant[field]), self.assertRaises(RulesUnapproved):
                validate_review(**variant)

    def test_approval_must_be_current_human_and_before_merge(self):
        changes = (
            {"state": "REQUEST_CHANGES"}, {"dismissed": True}, {"stale": True},
            {"commit_id": "d" * 40}, {"submitted_at": "2026-11-02T11:00:01Z"},
            {"submitted_at": "2026-11-02T11:00:02Z"}, {"submitted_at": "2026-11-02T11:00:00"},
            {"user": {"id": 1, "type": "Bot"}}, {"user": {"id": 2, "type": "User"}},
        )
        for change in changes:
            variant = evidence()
            variant["reviews"][0].update(change)
            with self.subTest(change=change), self.assertRaises(RulesUnapproved):
                validate_review(**variant)
        variant = evidence()
        later = deepcopy(variant["reviews"][0])
        later.update(id=21, state="REQUEST_CHANGES", submitted_at="2026-11-02T11:00:00.5Z")
        variant["reviews"].append(later)
        with self.assertRaises(RulesUnapproved):
            validate_review(**variant)
        variant = evidence()
        variant["reviews"].append(deepcopy(variant["reviews"][0]))
        with self.assertRaises(RulesUnapproved):
            validate_review(**variant)
        variant = evidence()
        variant["human_reviewers"] = frozenset({1, 3})
        second = deepcopy(variant["reviews"][0])
        second.update(id=21, user={"id": 3, "type": "User"}, state="REQUEST_CHANGES")
        variant["reviews"].append(second)
        with self.assertRaises(RulesUnapproved):
            validate_review(**variant)
        for reviewer in (1, 3):
            variant = evidence()
            variant["human_reviewers"] = frozenset({1, 3})
            conflict = deepcopy(variant["reviews"][0])
            conflict.update(id=21, user={"id": reviewer, "type": "User"}, state="CHANGES_REQUESTED",
                            submitted_at="2026-11-02T11:00:00.5Z")
            variant["reviews"].append(conflict)
            with self.subTest(reviewer=reviewer), self.assertRaises(RulesUnapproved):
                validate_review(**variant)
        for state in (None, "UNKNOWN", [], "DISMISSED"):
            variant = evidence()
            later = deepcopy(variant["reviews"][0])
            later.update(id=21, state=state, submitted_at="2026-11-02T11:00:00.5Z")
            variant["reviews"].append(later)
            with self.subTest(state=state), self.assertRaises(RulesUnapproved):
                validate_review(**variant)


if __name__ == "__main__":
    unittest.main()
