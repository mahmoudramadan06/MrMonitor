from agent.collectors.winevents_parse import parse_event_xml

def X(eid, data="", ud=""):
    return ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>%s</EventID>'
            '<TimeCreated SystemTime="2026-12-01T01:00:00.000Z"/></System><EventData>%s</EventData>%s</Event>' % (eid, data, ud))

def D(**kw): return "".join('<Data Name="%s">%s</Data>' % (k, v) for k, v in kw.items())

def test_rdp_logon():
    ev, r = parse_event_xml(X(4624, D(TargetUserName="ahmed", TargetDomainName="CORP", LogonType="10", IpAddress="10.0.0.9")))
    assert r == "ok" and ev["event_type"] == "rdp_logon" and ev["data"]["source_ip"] == "10.0.0.9"

def test_console_logon_and_loopback_ip_hidden():
    ev, _ = parse_event_xml(X(4624, D(TargetUserName="sara", LogonType="2", IpAddress="127.0.0.1")))
    assert ev["event_type"] == "logon" and ev["data"]["source_ip"] is None

def test_noise_dropped_with_reason():
    assert parse_event_xml(X(4624, D(TargetUserName="svc", LogonType="3")))[1] == "non_interactive"
    assert parse_event_xml(X(4624, D(TargetUserName="DESKTOP$", LogonType="2")))[1] == "system_account"
    assert parse_event_xml(X(4624, D(TargetUserName="SYSTEM", LogonType="5")))[1] == "system_account"

def test_failed_logon_and_log_cleared():
    ev, _ = parse_event_xml(X(4625, D(TargetUserName="admin", LogonType="10", IpAddress="1.2.3.4", Status="0xc000006d")))
    assert ev["event_type"] == "logon_failed" and ev["severity"] == "warning"
    ev, _ = parse_event_xml(X(1102, "", '<UserData><LogFileCleared><SubjectUserName>evil</SubjectUserName></LogFileCleared></UserData>'))
    assert ev["event_type"] == "log_cleared" and ev["severity"] == "critical" and ev["data"]["user"] == "evil"

def test_garbage_never_raises():
    for bad in ("", "<", "<Event/>", X("abc"), X(9999)):
        ev, r = parse_event_xml(bad); assert ev is None and r != "ok"
