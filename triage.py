"""Build an evidence-linked incident timeline from normalized JSONL audit events."""
import argparse
from collections import defaultdict
from datetime import datetime, timezone
import json
import ipaddress
from pathlib import Path


def timestamp(value):
    date=datetime.fromisoformat(value.replace('Z','+00:00'))
    if date.tzinfo is None:
        raise ValueError('timezone required')
    return date.astimezone(timezone.utc)


def investigate(rows):
    events=[]
    ids=set()
    for line,row in enumerate(rows,1):
        required={'id','time','account','tenant','action','result'}
        if not isinstance(row,dict) or not required.issubset(row):
            raise ValueError(f'invalid event on line {line}')
        if any(not isinstance(row[key],str) or not row[key] for key in required):
            raise ValueError(f'invalid event fields on line {line}')
        if row['id'] in ids:
            raise ValueError('duplicate event id')
        ids.add(row['id'])
        events.append((timestamp(row['time']),row))
    events.sort(key=lambda item:item[0])
    history=defaultdict(list)
    sources=defaultdict(list)
    findings=[]
    for stamp,event in events:
        key=event['account'],event['tenant']
        recent=[(t,e) for t,e in history[key] if 0<=(stamp-t).total_seconds()<=300]
        failures=[e for _,e in recent if e['action']=='login' and e['result']=='failure']
        if event['action']=='login' and event['result']=='success' and len(failures)>=5:
            findings.append({'rule':'login_after_repeated_failures','severity':'high','evidence':[e['id'] for e in failures]+[event['id']]})
        logins=[e for _,e in recent if e['action']=='login' and e['result']=='success']
        if event['action']=='export' and event['result']=='success':
            records=event.get('records')
            if type(records) is not int or records<0:
                raise ValueError('export records must be a nonnegative integer')
            if records>=1000 and logins:
                findings.append({'rule':'large_export_after_login','severity':'medium','evidence':[logins[-1]['id'],event['id']]})
        if event['action']=='role_change' and event['result']=='success' and event.get('actor_role')!='admin':
            findings.append({'rule':'unexpected_role_change','severity':'high','evidence':[event['id']]})
        if event['action']=='login' and event['result']=='failure' and event.get('ip'):
            source = str(ipaddress.ip_address(event['ip']))
            previous = [(t, e) for t, e in sources[source] if (stamp-t).total_seconds() <= 300]
            accounts = {e['account'] for _, e in previous}
            previous.append((stamp, event))
            if len(accounts) < 5 and len(accounts | {event['account']}) >= 5:
                findings.append({'rule':'password_spray','severity':'high',
                                 'evidence':[e['id'] for _, e in previous]})
            sources[source] = previous
        history[key]=recent+[(stamp,event)]
    return {'events':len(events),'findings':findings,'timeline':[row for _,row in events]}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('events',type=Path)
    args=parser.parse_args()
    try:
        with args.events.open(encoding='utf-8') as file:
            result=investigate([json.loads(line) for line in file])
    except (OSError,ValueError,TypeError) as error:
        parser.exit(2,f'{error}\n')
    print(json.dumps(result,ensure_ascii=False,indent=2))
    return int(bool(result['findings']))


if __name__=='__main__':
    raise SystemExit(main())
