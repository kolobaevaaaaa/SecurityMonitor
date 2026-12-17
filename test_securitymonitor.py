import json
import sqlite3
import secrets
from contextlib import closing
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import pytest
import database
import rules
import detector
import responder
import auth
import whitelist
import rule_manager
import firewall
import reports
import collector


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = tmp_path / 'test.db'
    for module in (database, rules, detector, responder, auth,
                   whitelist, rule_manager, reports, collector):
        monkeypatch.setattr(module, 'DB_PATH', path)
    monkeypatch.setattr(responder, 'REAL_PROTECTION', False)
    monkeypatch.setattr(responder, 'block_ip', Mock())
    monkeypatch.setattr(responder, 'unblock_ip', Mock())
    monkeypatch.setattr(firewall.subprocess, 'run', Mock(side_effect=RuntimeError('External command forbidden in tests')))
    rules.init_rules()
    return path


def sql(db, query, params=()):
    with closing(sqlite3.connect(db)) as conn:
        cur = conn.execute(query, params)
        rows = cur.fetchall()
        conn.commit()
        return rows


def event(db, second, ip='192.0.2.10', user='alice', code=4625,
          status='0xc000006a', real=False):
    moment = datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=second)
    source = None
    record = None
    if real:
        sql(db, "INSERT INTO sources(name,channel) SELECT 'Local Windows','Security' WHERE NOT EXISTS (SELECT 1 FROM sources)")
        source = sql(db, 'SELECT id FROM sources')[0][0]
        record = second + 1
    sql(db, 'INSERT INTO events(event_id,timestamp,source_ip,username,status,source_id,record_id) VALUES(?,?,?,?,?,?,?)',
        (code, moment.isoformat(), ip, user, status, source, record))


def count(db, code):
    return sql(db, 'SELECT COUNT(*) FROM incidents WHERE rule_code=?', (code,))[0][0]


def incident(db, ip='192.0.2.10', simulated=1, age=0):
    moment = datetime.now(timezone.utc) - timedelta(seconds=age)
    sql(db, 'INSERT INTO incidents(rule_code,timestamp,source_ip,severity,description,is_simulated) VALUES(?,?,?,?,?,?)',
        ('P1', moment.isoformat(), ip, 'Medium', json.dumps({'addresses':[ip]}), simulated))


def test_schema(db):
    names = {r[0] for r in sql(db, "SELECT name FROM sqlite_master WHERE type='table'")}
    assert {'events','incidents','blocks','whitelist','rules','sources','users','audit_log'} <= names
    database.init_db()


def test_rules(db):
    assert sql(db, 'SELECT code,threshold,time_window FROM rules ORDER BY code') == [('P1',5,300),('P2',10,600),('P3',20,900),('P4',1,86400),('P5',3,300)]
    rule_manager.update_rule('P1',6,300,'Medium',1)
    rules.init_rules()
    assert rule_manager.get_rules()[0][2] == 6


@pytest.mark.parametrize('code,threshold,window,enabled', [('P1',0,300,1),('P1',5,0,1),('P3',4,900,1),('P4',2,86400,1),('P9',5,300,1),('P1',5,300,2)])
def test_invalid_rule(db,code,threshold,window,enabled):
    with pytest.raises(ValueError):
        rule_manager.update_rule(code,threshold,window,'Medium',enabled)


@pytest.mark.parametrize('n,expected', [(4,0),(5,1),(6,1)])
def test_p1_threshold(db,n,expected):
    for i in range(n): event(db,i)
    detector.detect_attacks()
    assert count(db,'P1') == expected


@pytest.mark.parametrize('last,expected', [(300,1),(301,0)])
def test_p1_window(db,last,expected):
    for i in range(4): event(db,i)
    event(db,last)
    detector.detect_attacks()
    assert count(db,'P1') == expected


@pytest.mark.parametrize('n,expected', [(9,0),(10,1)])
def test_p2(db,n,expected):
    for i in range(n): event(db,i,user=f'user{i}')
    detector.detect_attacks()
    assert count(db,'P2') == expected


@pytest.mark.parametrize('n,ips,expected', [(19,5,0),(20,4,0),(20,5,1)])
def test_p3(db,n,ips,expected):
    for i in range(n): event(db,i,ip=f'198.51.100.{i%ips+1}')
    detector.detect_attacks()
    assert count(db,'P3') == expected


@pytest.mark.parametrize('delay,related,expected', [(1,True,1),(86400,True,1),(86401,True,0),(1,False,0)])
def test_p4(db,delay,related,expected):
    for i in range(5): event(db,i)
    event(db,4+delay,ip='192.0.2.20',user='alice' if related else 'bob',code=4624)
    detector.detect_attacks()
    assert count(db,'P4') == expected


@pytest.mark.parametrize('n,status,expected', [(2,'0xc0000064',0),(3,'0xc0000064',1),(3,'0xc000006a',0)])
def test_p5(db,n,status,expected):
    for i in range(n): event(db,i,status=status)
    detector.detect_attacks()
    assert count(db,'P5') == expected


def test_duplicate_incidents(db):
    for i in range(5): event(db,i)
    detector.detect_attacks()
    detector.detect_attacks()
    assert count(db,'P1') == 1


def test_separate_sources(db):
    for i in range(3): event(db,i,real=True)
    for i in range(3,5): event(db,i)
    detector.detect_attacks()
    assert count(db,'P1') == 0
    for i in range(5,7): event(db,i,real=True)
    detector.detect_attacks()
    assert sql(db,"SELECT is_simulated FROM incidents WHERE rule_code='P1'") == [(0,)]


def test_disabled_rule(db):
    rule_manager.update_rule('P1',5,300,'Medium',0)
    for i in range(5): event(db,i)
    detector.detect_attacks()
    assert count(db,'P1') == 0


def test_whitelist(db):
    assert whitelist.add_ip('::ffff:192.0.2.10') == '192.0.2.10'
    with pytest.raises(ValueError): whitelist.add_ip('192.0.2.10')
    incident(db)
    responder.process_incidents()
    assert sql(db,'SELECT COUNT(*) FROM blocks') == [(0,)]
    assert whitelist.remove_ip('192.0.2.10')
    assert not whitelist.remove_ip('192.0.2.10')


def test_progressive_blocks(db):
    for duration in (900,3600,86400,None):
        incident(db)
        responder.process_incidents()
        start,end = sql(db,'SELECT blocked_at,expires_at FROM blocks ORDER BY id DESC LIMIT 1')[0]
        if duration is None: assert end is None
        else: assert (datetime.fromisoformat(end)-datetime.fromisoformat(start)).total_seconds() == duration
        sql(db,'UPDATE blocks SET active=0')
    responder.block_ip.assert_not_called()


def test_expiration(db):
    incident(db)
    responder.process_incidents()
    sql(db,'UPDATE blocks SET expires_at=?', ((datetime.now(timezone.utc)-timedelta(seconds=1)).isoformat(),))
    responder.process_incidents()
    assert sql(db,'SELECT active FROM blocks') == [(0,)]
    responder.unblock_ip.assert_not_called()


def test_real_mock(db,monkeypatch):
    monkeypatch.setattr(responder,'REAL_PROTECTION',True)
    incident(db,simulated=0)
    responder.process_incidents()
    responder.block_ip.assert_called_once_with('192.0.2.10')
    assert sql(db,'SELECT is_real FROM blocks') == [(1,)]
    sql(db,'UPDATE blocks SET expires_at=?', ((datetime.now(timezone.utc)-timedelta(seconds=1)).isoformat(),))
    responder.process_incidents()
    responder.unblock_ip.assert_called_once_with('192.0.2.10')
    assert sql(db,'SELECT active FROM blocks') == [(0,)]


def test_simulation_never_blocks_real(db,monkeypatch):
    monkeypatch.setattr(responder,'REAL_PROTECTION',True)
    incident(db)
    responder.process_incidents()
    responder.block_ip.assert_not_called()
    assert sql(db,'SELECT is_real FROM blocks') == [(0,)]


def test_old_incident(db,monkeypatch):
    monkeypatch.setattr(responder,'REAL_PROTECTION',True)
    incident(db,simulated=0,age=600)
    responder.process_incidents()
    responder.block_ip.assert_not_called()
    assert sql(db,'SELECT COUNT(*) FROM blocks') == [(0,)]


def test_auth(db):
    password = secrets.token_urlsafe(24)
    assert not auth.admin_exists()
    uid = auth.create_admin('admin',password)
    assert auth.admin_exists()
    stored = sql(db,'SELECT password_hash FROM users')[0][0]
    assert stored.startswith('$argon2id$') and stored != password
    assert auth.authenticate('admin',password)['id'] == uid
    assert auth.authenticate('admin',password+'x') is None
    assert auth.authenticate('unknown',password) is None
    actions = [r[0] for r in sql(db,'SELECT action FROM audit_log ORDER BY id')]
    assert actions == ['ADMIN_CREATED','LOGIN_SUCCESS','LOGIN_FAILED','LOGIN_FAILED']
    with pytest.raises(ValueError): auth.create_admin('other',password)


def test_short_password(db):
    with pytest.raises(ValueError): auth.create_admin('admin','short')


@pytest.mark.parametrize('ip', ['127.0.0.1','::1','0.0.0.0','224.0.0.1','169.254.1.1','fe80::1%3','invalid'])
def test_protected_ip(ip):
    with pytest.raises(ValueError): firewall.validate_ip(ip)


def test_valid_ip():
    assert firewall.validate_ip('::ffff:192.0.2.10') == '192.0.2.10'
    assert firewall.validate_ip('2001:db8::1') == '2001:db8::1'


def test_xml():
    from defusedxml.common import DefusedXmlException
    with pytest.raises(DefusedXmlException):
        collector.ET.fromstring('<!DOCTYPE x [<!ENTITY a "test">]><x>&a;</x>',forbid_dtd=True,forbid_entities=True,forbid_external=True)
    assert collector.ET.fromstring('<x>ok</x>',forbid_dtd=True,forbid_entities=True,forbid_external=True).text == 'ok'


@pytest.mark.parametrize('value', ['=1+1','+1','-1','@SUM(A1)','  =1','\ttext'])
def test_csv_safety(value):
    assert reports.safe_csv_value(value) == "'"+value


def test_reports(db,tmp_path):
    event(db,0)
    for kind in reports.REPORT_NAMES:
        headers,rows = reports.get_report_data(kind)
        path = tmp_path / (kind+'.csv')
        assert reports.export_csv(kind,path,'admin') == len(rows)
        assert path.stat().st_size > 0
    assert len(reports.get_report_data('summary')[1]) == 16
    assert reports.pdf_text('<x>&') == '&lt;x&gt;&amp;'
    with pytest.raises(ValueError): reports.get_report_data('unknown')


# Добавить в конец test_securitymonitor.py
import audit
import monitor
from threading import Event


def test_audit_extended(db, monkeypatch):
    monkeypatch.setattr(audit, 'DB_PATH', db)
    uid = auth.create_admin('admin', secrets.token_urlsafe(24))
    auth.write_audit('LOGIN_SUCCESS', 'ok', uid)
    auth.write_audit('CUSTOM')
    rows = audit.get_audit_log(2)
    assert len(rows) == 2
    assert rows[0][2:] == ('Не определен', 'CUSTOM', '')
    assert rows[1][2:] == ('admin', 'Успешный вход', 'ok')


def test_monitor_cycle(db, monkeypatch):
    entered = Event()
    release = Event()
    m = monitor.Monitor(interval=0.01)
    def collect():
        entered.set()
        release.wait(3)
    monkeypatch.setattr(monitor, 'collect_events', collect)
    detect = Mock()
    respond = Mock()
    monkeypatch.setattr(monitor, 'detect_attacks', detect)
    monkeypatch.setattr(monitor, 'process_incidents', respond)
    assert not m.is_running()
    assert m.start()
    try:
        assert entered.wait(3)
        assert m.is_running()
        assert not m.start()
    finally:
        m.stop()
        release.set()
        m.thread.join(5)
    assert not m.is_running()
    detect.assert_called_once()
    respond.assert_called_once()
    assert [m.messages.get_nowait()[0] for _ in range(3)] == ['status','updated','status']


def test_monitor_error(db, monkeypatch):
    m = monitor.Monitor()
    monkeypatch.setattr(monitor, 'collect_events', Mock(side_effect=RuntimeError('test error')))
    m.run()
    assert m.stop_event.is_set()
    assert m.messages.get_nowait()[0] == 'status'
    assert m.messages.get_nowait() == ('error','test error')
    assert m.messages.get_nowait()[0] == 'status'


def test_collector_mock(db, monkeypatch):
    api = collector.win32evtlog
    handle = Mock()
    items = [Mock() for _ in range(4)]
    valid = '''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4625</EventID><EventRecordID>42</EventRecordID><TimeCreated SystemTime="2026-01-01T00:00:00Z"/></System><EventData><Data Name="TargetUserName">alice</Data><Data Name="IpAddress">192.0.2.10</Data><Data Name="SubStatus">0xc0000064</Data></EventData></Event>'''
    monkeypatch.setattr(api, 'EvtQuery', Mock(return_value=handle))
    monkeypatch.setattr(api, 'EvtNext', Mock(return_value=items))
    monkeypatch.setattr(api, 'EvtRender', Mock(side_effect=[valid, valid, '<bad', '<!DOCTYPE x><x/>'] * 2))
    collector.collect_events()
    collector.collect_events()
    assert sql(db, 'SELECT event_id,record_id,username,status FROM events') == [(4625,42,'alice','0xc0000064')]
    assert handle.Close.call_count == 2
    assert all(item.Close.call_count == 2 for item in items)


def test_firewall_commands_mock(db, monkeypatch):
    path = r'C:\Windows\System32\netsh.exe'
    monkeypatch.setattr(firewall, 'get_netsh_path', lambda: path)
    run = Mock(return_value=Mock(returncode=0, stdout='OK', stderr=''))
    monkeypatch.setattr(firewall.subprocess, 'run', run)
    firewall.block_ip('192.0.2.10')
    args, kwargs = run.call_args
    assert args[0][:5] == [path,'advfirewall','firewall','add','rule']
    assert 'remoteip=192.0.2.10' in args[0]
    assert kwargs['shell'] is False
    firewall.show_rule('192.0.2.10')
    assert run.call_args.args[0][3] == 'show'
    firewall.unblock_ip('192.0.2.10')
    assert run.call_args.args[0][3] == 'delete'
    with pytest.raises(ValueError):
        firewall.run_command('invalid','192.0.2.10')
    run.return_value.returncode = 1
    with pytest.raises(RuntimeError):
        firewall.block_ip('192.0.2.10')


@pytest.mark.parametrize('kind', list(reports.REPORT_NAMES))
def test_pdf_extended(db, tmp_path, kind):
    event(db, 0)
    path = tmp_path / (kind + '.pdf')
    assert reports.export_pdf(kind, path, 'admin') == len(reports.get_report_data(kind)[1])
    assert path.read_bytes().startswith(b'%PDF-')


def test_responder_failure(db, monkeypatch):
    monkeypatch.setattr(responder, 'REAL_PROTECTION', True)
    responder.block_ip.side_effect = RuntimeError('mock failure')
    incident(db, simulated=0)
    responder.process_incidents()
    assert sql(db,'SELECT COUNT(*) FROM blocks') == [(0,)]
    assert sql(db,'SELECT status FROM incidents') == [('new',)]


def test_responder_disallowed(db, monkeypatch):
    monkeypatch.setattr(responder, 'REAL_PROTECTION', True)
    incident(db, ip='192.0.2.20', simulated=0)
    responder.process_incidents()
    responder.block_ip.assert_not_called()
    assert sql(db,'SELECT status FROM incidents') == [('new',)]


def test_responder_existing(db):
    incident(db)
    incident(db)
    responder.process_incidents()
    assert sql(db,'SELECT COUNT(*) FROM blocks') == [(1,)]


def test_whitelist_read(db):
    whitelist.add_ip('192.0.2.10',' test ')
    assert whitelist.get_whitelist()[0][1:] == ('192.0.2.10','test')


def test_invalid_username(db):
    with pytest.raises(ValueError):
        auth.create_admin('ab', secrets.token_urlsafe(24))


def test_invalid_severity(db):
    with pytest.raises(ValueError):
        rule_manager.update_rule('P1',5,300,'',1)


def test_missing_rule(db):
    sql(db,"DELETE FROM rules WHERE code='P1'")
    with pytest.raises(ValueError):
        rule_manager.update_rule('P1',5,300,'Medium',1)


def test_p1_distinct_accounts(db):
    for i in range(9):
        event(db, i, user=f"user{i}")

    detector.detect_attacks()

    assert count(db, "P1") == 0
    assert count(db, "P2") == 0


def test_p1_mixed_accounts(db):
    for i in range(5):
        event(db, i * 2, user="alice")

    for i in range(3):
        event(db, i * 2 + 1, user=f"user{i}")

    detector.detect_attacks()

    assert count(db, "P1") == 1
    assert count(db, "P2") == 0


def test_p1_separate_addresses(db):
    for i in range(4):
        event(db, i, ip="192.0.2.10")
        event(db, i, ip="192.0.2.20")

    detector.detect_attacks()

    assert count(db, "P1") == 0


def test_p2_without_p1(db):
    for i in range(10):
        event(db, i, user=f"user{i}")

    detector.detect_attacks()

    assert count(db, "P1") == 0
    assert count(db, "P2") == 1


def test_auth_counter_reset(db):

    password = secrets.token_urlsafe(24)

    auth.create_admin("admin", password)

    for _ in range(4):

        assert auth.authenticate(
            "admin", "wrong"
        ) is None

    assert auth.get_lock_state("admin") == (4, 0)

    assert auth.authenticate(
        "admin", password
    ) is not None

    assert auth.get_lock_state("admin") == (0, 0)


def test_auth_expired_lock(db, monkeypatch):

    clock = [
        datetime(2026, 1, 1, tzinfo=timezone.utc)
    ]

    monkeypatch.setattr(
        auth,
        "current_time",
        lambda: clock[0]
    )

    password = secrets.token_urlsafe(24)

    auth.create_admin("admin", password)

    for _ in range(5):

        auth.authenticate("admin", "wrong")

    assert auth.get_lock_state("admin") == (5, 900)

    clock[0] += timedelta(seconds=900)

    auth.authenticate("admin", "wrong")

    assert auth.get_lock_state("admin") == (1, 0)


def test_auth_migration(tmp_path, monkeypatch):

    path = tmp_path / "old_database.db"

    monkeypatch.setattr(database, "DB_PATH", path)

    sql(path, """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL
        )
    """)

    old_hash = auth.hasher.hash(
        secrets.token_urlsafe(24)
    )

    sql(path, """
        INSERT INTO users
        VALUES (?, ?, ?, ?)
    """, (1, "admin", old_hash, "admin"))

    database.init_db()

    result = sql(path, """
        SELECT username, password_hash,
               failed_attempts, locked_until
        FROM users
    """)

    assert result == [("admin", old_hash, 0, None)]
