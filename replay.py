"""Reproduce four detections and benign controls; compute fixture-only precision/recall."""
import json
from triage import investigate


def dataset():
    rows = []
    def add(identifier, account, action, result, second, **extra):
        rows.append(dict(id=identifier, time=f'2026-12-03T10:00:{second:02d}Z',
                         account=account, tenant='shop', action=action, result=result, **extra))
    for i in range(5):
        add(f'failed-{i}', 'cashier', 'login', 'failure', i)
    add('suspicious-login', 'cashier', 'login', 'success', 6)
    add('bulk-export', 'cashier', 'export', 'success', 8, records=2000)
    add('unauthorized-role', 'cashier', 'role_change', 'success', 10, actor_role='cashier')
    for i in range(5):
        add(f'spray-{i}', f'user-{i}', 'login', 'failure', 15+i, ip='192.0.2.10')
    add('admin-change', 'administrator', 'role_change', 'success', 25, actor_role='admin')
    add('benign-login', 'operator', 'login', 'success', 30)
    add('small-export', 'operator', 'export', 'success', 32, records=12)
    return rows


def evaluate():
    rows = dataset()
    expected = {('login_after_repeated_failures', 'suspicious-login'),
                ('large_export_after_login', 'bulk-export'),
                ('unexpected_role_change', 'unauthorized-role'), ('password_spray', 'spray-4')}
    report = investigate(rows)
    actual = {(row['rule'], row['evidence'][-1]) for row in report['findings']}
    true_positives, false_positives, missed = len(actual & expected), len(actual - expected), len(expected - actual)
    return dict(events=rows, report=report, evaluation={
        'true_positive': true_positives, 'false_positive': false_positives, 'missed': missed,
        'precision': true_positives / len(actual) if actual else None,
        'recall': true_positives / len(expected), 'scope': 'fixed synthetic replay dataset'})


if __name__ == '__main__':
    print(json.dumps(evaluate(), indent=2))
