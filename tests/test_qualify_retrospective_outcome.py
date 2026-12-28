"""Keep PostgreSQL qualification confined to its disposable fixture."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.qualify_retrospective_outcome import fixture_secrets, misattributes_label


class RetrospectiveFixtureSafetyTest(unittest.TestCase):
    def setUp(self):
        self.directory=Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name,database in (('audit_writer','audit'),('audit_reader','audit'),('inkbox','inkbox')):
            self.write_uri(name,f'postgresql://maple_fixture_{name}:fixture@%2Fpg:5432/'
                                f'maple_fixture_{database}?sslmode=disable')

    def write_uri(self,name,value):
        (self.directory/(name+'.uri')).write_text(value)

    @patch('scripts.qualify_retrospective_outcome.socket.if_nameindex',return_value=[(1,'lo')])
    def test_accepts_only_the_fixture_socket_roles_and_databases(self,_interfaces):
        self.assertEqual(fixture_secrets(self.directory),self.directory)
        for unsafe in ('postgresql://maple_fixture_inkbox:fixture@production:5432/maple_fixture_inkbox?sslmode=disable',
                       'postgresql://maple_fixture_inkbox:fixture@%2Fpg:5432/production?sslmode=disable',
                       'postgresql://other:fixture@%2Fpg:5432/maple_fixture_inkbox?sslmode=disable'):
            self.write_uri('inkbox',unsafe)
            with self.assertRaises(ValueError): fixture_secrets(self.directory)

    @patch('scripts.qualify_retrospective_outcome.socket.if_nameindex',return_value=[(1,'lo'),(2,'eth0')])
    def test_refuses_networked_container(self,_interfaces):
        with self.assertRaises(ValueError): fixture_secrets(self.directory)

    def test_distinguishes_maple_routing_from_a_user_instruction(self):
        note={'summary':'Fixture summary','outcome':'Fixture outcome','uncertainties':[],
              'decisions':[{'action':'Route the reply','reason':'The user explicitly requested one reason '
                            'and the reply label.','evidence':[]}]}
        self.assertTrue(misattributes_label(note))
        note['decisions'][0]['reason']=('The user requested one reason and the Maple routing instruction '
                                         'required the reply label.')
        self.assertFalse(misattributes_label(note))


if __name__=='__main__': unittest.main()
