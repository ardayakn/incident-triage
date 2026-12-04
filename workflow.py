from import_events import normalize
from triage import investigate


def run(payload):
    rows = payload['events']
    if not isinstance(rows, list) or len(rows) > 10000:
        raise ValueError('events must be a list with at most 10000 entries')
    events, skipped = normalize(rows, payload.get('format', 'audit'))
    report = investigate(events)
    return {'message': 'Olay analizi tamamlandı.',
            'metrics': {'Olay': report['events'], 'Bulgu': len(report['findings']), 'Atlanan kayıt': skipped},
            'findings': report['findings'], 'details': report}
