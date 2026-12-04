import unittest
from triage import investigate


def event(identifier,action='login',result='failure',**extras):
    return dict(id=identifier,time='2026-12-03T10:00:00Z',account='example',tenant='alpha',action=action,result=result,**extras)


class TriageTests(unittest.TestCase):
    def test_failure_then_login_links_evidence(self):
        rows=[event(str(i)) for i in range(5)]+[event('success',result='success')]
        finding=investigate(rows)['findings'][0]
        self.assertEqual(finding['evidence'],['0','1','2','3','4','success'])

    def test_foreign_tenant_does_not_contribute(self):
        rows=[dict(event(str(i)),tenant='beta') for i in range(5)]+[event('success',result='success')]
        self.assertEqual(investigate(rows)['findings'],[])

    def test_small_export_is_benign(self):
        rows=[event('login',result='success'),event('export',action='export',result='success',records=10)]
        self.assertEqual(investigate(rows)['findings'],[])

    def test_non_admin_role_change_is_flagged(self):
        result=investigate([event('role',action='role_change',result='success',actor_role='cashier')])
        self.assertEqual(result['findings'][0]['rule'],'unexpected_role_change')

    def test_duplicate_evidence_ids_are_rejected(self):
        with self.assertRaises(ValueError):
            investigate([event('same'),event('same')])

    def test_four_replay_cases_and_benign_controls(self):
        from replay import evaluate
        result = evaluate()['evaluation']
        self.assertEqual((result['true_positive'], result['false_positive'], result['missed']), (4, 0, 0))

    def test_journal_import(self):
        from import_events import normalize
        events, skipped = normalize([dict(SYSLOG_IDENTIFIER='sshd', MESSAGE='Failed password for demo from 192.0.2.1 port 22 ssh2', __REALTIME_TIMESTAMP='1000000')], 'journal')
        self.assertEqual(events[0]['time'], '1970-01-01T00:00:01+00:00')
        self.assertEqual(skipped, 0)
