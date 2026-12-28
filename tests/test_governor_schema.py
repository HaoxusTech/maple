"""First-party checks for the exact CheckBox model response contract."""

import unittest

from maple.governor_schema import InvalidDecision, parse_decision


class GovernorSchemaTest(unittest.TestCase):
    def test_approval_needs_no_reason_but_rejection_does(self):
        self.assertEqual(parse_decision(b'{"decision":true,"explaination":"","mutating":false}').explaination, '')
        with self.assertRaises(InvalidDecision):
            parse_decision(b'{"decision":false,"explaination":"","mutating":true}')

    def test_preserves_the_reason_for_both_decisions(self):
        for decision in (True, False):
            for mutating in (True,False):
                raw = ('{"decision": ' + str(decision).lower() + ', "explaination": "  Reason Ω\\nnext  ", '
                       '"mutating": '+str(mutating).lower()+'}').encode()
                result = parse_decision(raw)
                self.assertIs(result.decision, decision)
                self.assertIs(result.mutating, mutating)
                self.assertEqual(result.explaination, "  Reason Ω\nnext  ")

    def test_malformed_ambiguous_or_non_boolean_results_are_refused(self):
        invalid = (
            b"", b"not-json", b"[]", b'null', b'{"decision": true}',
            b'{"decision":true,"explaination":""}',
            b'{"decision":true,"explaination":"","mutating":1}',
            b'{"decision":true,"explaination":"","mutating":"true"}',
            b'{"decision":true,"explaination":"","mutating":null}',
            b'{"decision":true,"reason":"","mutating":true}',
            b'{"decision":true,"explaination":"","mutating":true,"mutating":false}',
            b'{"decision": true, "explanation": "wrong field"}',
            b'{"decision": true, "explaination": "ok", "mutating": true, "extra": 1}',
            b'{"decision": true, "decision": false, "explaination": "ok", "mutating": true}',
            b'{"decision": 1, "explaination": "ok", "mutating": true}',
            b'{"decision": "true", "explaination": "ok", "mutating": true}',
            b'{"decision": true, "explaination": null, "mutating": true}',
            b'{"decision": true, "explaination": "   ", "mutating": true}',
            b'{"decision": true, "explaination": "\\u200b", "mutating": true}',
            b'{"decision": true, "explaination": "bad\\u001bsequence", "mutating": true}',
            b'{"decision": true, "explaination": "bad\\ud800", "mutating": true}',
            b'{"decision": NaN, "explaination": "ok", "mutating": true}', b'\xff',
        )
        for raw in invalid:
            with self.subTest(raw=raw), self.assertRaises(InvalidDecision):
                parse_decision(raw)


if __name__ == "__main__":
    unittest.main()
