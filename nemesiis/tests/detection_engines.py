"""Run every detection rule over a list of generic events, in each engine.

A generic event is a dict with TestCase, kind (process, file, network, dns, task), Sysmon
field names, and optionally time, host, action (file: FileCreated or FileDeleted), inbound
(network) and event_id (task: 4698 registered, 4702 updated). Each engine maps it to the schema its rules expect and
returns {(form, rule): {TestCase, ...}}, where form is a folder under detections/.
"""
import base64
import sys
import json
import os
import re
import sqlite3
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

DET = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "detections")
FORMS = {"sigma": ".yml", "kql/defender_xdr": ".kql", "kql/sentinel": ".kql", "splunk": ".spl"}
DEFAULT_TIME = datetime(2026, 12, 1, tzinfo=timezone.utc)
SIGMA_KIND = {"process_creation": "process", "file_event": "file", "network_connection": "network",
              "dns_query": "dns", "security": "task"}
SIGMA_COLUMNS = {
    "process": ["Image", "CommandLine", "ParentImage", "ParentCommandLine", "OriginalFileName", "Hashes"],
    "file": ["TargetFilename", "Image"],
    "network": ["DestinationIp"],
    "dns": ["QueryName"],
    "task": ["EventID", "TaskName"],
}


def rules():
    return sorted(f[:-4] for f in os.listdir(os.path.join(DET, "sigma")) if f.endswith(".yml"))


def read(form, rule):
    with open(os.path.join(DET, form, rule + FORMS[form]), encoding="utf-8") as f:
        return f.read()


def level(rule):
    return re.search(r"^level:\s*(\w+)", read("sigma", rule), re.M).group(1)


def leaf(path):
    return path.rsplit("\\", 1)[-1]


def sha256(e):
    m = re.search(r"SHA256=([0-9A-Fa-f]{64})", e.get("Hashes", ""))
    return m.group(1) if m else ""


def when(e):
    return e.get("time", DEFAULT_TIME)


# --- Sigma in SQLite ---------------------------------------------------------------------------

def run_sigma(events):
    from sigma.backends.sqlite import sqliteBackend
    from sigma.collection import SigmaCollection

    def row(e, cols):
        return [e["TestCase"]] + [e.get("event_id", 4698) if c == "EventID" else e[c] for c in cols]

    def in_category(e, kind):  # Sigma file_event is file creation; a delete is another category
        return e["kind"] == kind and e.get("action", "FileCreated") == "FileCreated"

    dbs = {}
    for kind, cols in SIGMA_COLUMNS.items():
        db = sqlite3.connect(":memory:")
        db.create_function("REGEXP", 2, lambda p, v: v is not None and re.search(p, v) is not None)
        # Sigma equality is case-insensitive; the backend relies on NOCASE columns for that.
        db.execute(f"CREATE TABLE logs (TestCase, {', '.join(c + ' COLLATE NOCASE' for c in cols)})")
        db.executemany(f"INSERT INTO logs VALUES ({', '.join('?' * (len(cols) + 1))})",
                       (row(e, cols) for e in events if in_category(e, kind)))
        dbs[kind] = db
    backend, results = sqliteBackend(), {}
    for rule in rules():
        collection = SigmaCollection.from_yaml(read("sigma", rule))
        queries = backend.convert(collection)
        assert len(collection.rules) == 1 and len(queries) == 1, f"{rule}: expected one rule and one query"
        ls = collection.rules[0].logsource
        query = queries[0].replace("SELECT *", "SELECT TestCase", 1)
        results[("sigma", rule)] = {r[0] for r in dbs[SIGMA_KIND[ls.category or ls.service]].execute(query)}
    return results


# --- KQL in the Kusto emulator -----------------------------------------------------------------

DEFENDER = "Timestamp:datetime, DeviceName"
SENTINEL = "TimeGenerated:datetime, DvcHostname"
KUSTO_TABLES = {
    "DeviceProcessEvents": DEFENDER + ", FileName, FolderPath, ProcessCommandLine, ProcessVersionInfoOriginalFileName, "
                           "SHA256, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine",
    "DeviceFileEvents": DEFENDER + ", ActionType, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessFolderPath",
    "DeviceNetworkEvents": DEFENDER + ", ActionType, RemoteIP",
    "DeviceEvents": DEFENDER + ", ActionType, AdditionalFields:dynamic",
    "imProcessCreate": SENTINEL + ", TargetProcessName, TargetProcessCommandLine, TargetProcessFileOriginalName, "
                       "TargetProcessSHA256, ActingProcessName, ActingProcessCommandLine",
    "imFileEvent": SENTINEL + ", EventType, TargetFilePath, TargetFileName, ActingProcessName",
    "imNetworkSession": SENTINEL + ", DstIpAddr",
    "imDns": SENTINEL + ", DnsQuery",
    "SecurityEvent": "TimeGenerated:datetime, Computer, EventID:int, EventData",
}


def kusto_rows(e):
    """The same event as Defender XDR and Sentinel (ASIM / SecurityEvent) record it."""
    k, ts, host = e["kind"], when(e).isoformat(), e.get("host", "iis01")
    d = dict(Timestamp=ts, DeviceName=host)
    s = dict(TimeGenerated=ts, DvcHostname=host)
    if k == "process":
        yield "DeviceProcessEvents", dict(
            d, FileName=leaf(e["Image"]), FolderPath=e["Image"], ProcessCommandLine=e["CommandLine"],
            ProcessVersionInfoOriginalFileName=e["OriginalFileName"], SHA256=sha256(e),
            InitiatingProcessFileName=leaf(e["ParentImage"]), InitiatingProcessFolderPath=e["ParentImage"],
            InitiatingProcessCommandLine=e["ParentCommandLine"])
        yield "imProcessCreate", dict(
            s, TargetProcessName=e["Image"], TargetProcessCommandLine=e["CommandLine"],
            TargetProcessFileOriginalName=e["OriginalFileName"], TargetProcessSHA256=sha256(e),
            ActingProcessName=e["ParentImage"], ActingProcessCommandLine=e["ParentCommandLine"])
    elif k == "file":
        action = e.get("action", "FileCreated")
        yield "DeviceFileEvents", dict(
            d, ActionType=action, FileName=leaf(e["TargetFilename"]), FolderPath=e["TargetFilename"],
            InitiatingProcessFileName=leaf(e["Image"]), InitiatingProcessFolderPath=e["Image"])
        yield "imFileEvent", dict(s, EventType=action, TargetFilePath=e["TargetFilename"],
                                  TargetFileName=leaf(e["TargetFilename"]), ActingProcessName=e["Image"])
    elif k == "network":
        # Defender's RemoteIP is the other end, whichever side opened the connection.
        yield "DeviceNetworkEvents", dict(d, ActionType="InboundConnectionAccepted" if e.get("inbound") else "ConnectionSuccess",
                                          RemoteIP=e["SourceIp"] if e.get("inbound") else e["DestinationIp"])
        yield "imNetworkSession", dict(s, DstIpAddr=e["DestinationIp"])
    elif k == "dns":
        yield "DeviceEvents", dict(d, ActionType="DnsQueryResponse", AdditionalFields={"DnsQueryString": e["QueryName"]})
        yield "imDns", dict(s, DnsQuery=e["QueryName"])
    elif k == "task":
        event_id = e.get("event_id", 4698)
        action = {4698: "ScheduledTaskCreated", 4702: "ScheduledTaskUpdated"}[event_id]
        yield "DeviceEvents", dict(d, ActionType=action, AdditionalFields={"TaskName": e["TaskName"]})
        yield "SecurityEvent", dict(TimeGenerated=ts, Computer=host, EventID=event_id, EventData=(
            '<EventData xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            '<Data Name="SubjectUserName">SYSTEM</Data>'
            f'<Data Name="TaskName">{e["TaskName"]}</Data></EventData>'))


def kusto(url, endpoint, csl):
    body = json.dumps({"db": "NetDefaultDB", "csl": csl}).encode()
    req = urllib.request.Request(f"{url}/v1/rest/{endpoint}", body, {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=600) as r:
            out = json.load(r)
    except urllib.error.HTTPError as err:
        raise RuntimeError(f"Kusto {err.code} on {csl.splitlines()[0][:120]}: "
                           f"{err.read().decode(errors='replace')[:2000]}") from err
    if out.get("Exceptions"):  # a partial failure still answers 200
        raise RuntimeError(f"Kusto error on {csl.splitlines()[0][:120]}: {out['Exceptions']}")
    return out


def run_kql(url, events, batch=10000):
    tables = {name: [] for name in KUSTO_TABLES}
    for e in events:
        for table, row in kusto_rows(e):
            tables[table].append(json.dumps(dict(row, TestCase=e["TestCase"])))
    for table, spec in KUSTO_TABLES.items():
        cols = ["TestCase:string"] + [c.strip() if ":" in c else c.strip() + ":string" for c in spec.split(",")]
        kusto(url, "mgmt", f".drop table {table} ifexists")
        kusto(url, "mgmt", f".create table {table} ({', '.join(cols)})")
        rows = tables[table]
        for i in range(0, len(rows), batch):
            kusto(url, "mgmt", f".ingest inline into table {table} with (format='multijson') <|\n"
                  + "\n".join(rows[i:i + batch]))
        # Inline ingestion drops unknown properties and nulls values it cannot convert, silently.
        check = kusto(url, "query", f"{table} | summarize n=count(), "
                      f"bad=countif(isempty(TestCase) or isnull({cols[1].split(':')[0]}))")
        n, bad = check["Tables"][0]["Rows"][0]
        ids = kusto(url, "query", f"{table} | distinct TestCase | count")["Tables"][0]["Rows"][0][0]  # dcount() estimates
        if (n, bad) != (len(rows), 0) or ids != len(rows):
            raise RuntimeError(f"Kusto {table}: loaded {n} rows ({ids} ids, {bad} incomplete), expected {len(rows)}")
    results = {}
    for form in ("kql/defender_xdr", "kql/sentinel"):
        for rule in rules():
            out = kusto(url, "query", "set notruncation;\n" + read(form, rule) + "\n| project TestCase")
            results[(form, rule)] = {row[0] for row in out["Tables"][0]["Rows"]}
    return results


# --- SPL in Splunk -----------------------------------------------------------------------------

# XML source names: Splunk's default [source::WinEventLog...] stanza turns field extraction
# off (the Windows add-on supplies it in production). The rules match both forms.
SYSMON = "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
SECURITY = "XmlWinEventLog:Security"
SOURCETYPE = "nemesiis:test:json"
SOURCETYPE_PROPS = {  # one JSON event per line, fields at search time, time from UtcTime
    "KV_MODE": "json", "SHOULD_LINEMERGE": "false", "LINE_BREAKER": "([\\r\\n]+)",
    "TIME_PREFIX": '"UtcTime": "', "TIME_FORMAT": "%Y-%m-%d %H:%M:%S.%3N", "MAX_TIMESTAMP_LOOKAHEAD": "40",
    "MAX_DAYS_AGO": "10000"}


def splunk_event(e):
    head = {"UtcTime": when(e).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3], "Computer": e.get("host", "iis01")}
    if e["kind"] == "task":
        field = "Task_Name" if e.get("classic") else "TaskName"
        return SECURITY, dict(head, EventCode=e.get("event_id", 4698), **{field: e["TaskName"]})
    if e.get("audit"):  # Security 4688, with the add-on's XML or classic field names
        names = (("NewProcessName", "ParentProcessName", "CommandLine") if e["audit"] == "xml"
                 else ("New_Process_Name", "Creator_Process_Name", "Process_Command_Line"))
        values = (e["Image"], e["ParentImage"], e["CommandLine"])
        return SECURITY, dict(head, EventCode=4688, **{n: v for n, v in zip(names, values) if v})
    code = {"process": 1, "file": 11, "network": 3, "dns": 22}[e["kind"]]
    if e.get("action") == "FileDeleted":
        code = 23
    fields = {c: e[c] for c in SIGMA_COLUMNS[e["kind"]] if e.get(c)}
    return SYSMON, dict(head, EventCode=code, **fields)


class SplunkError(RuntimeError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class Splunk:
    def __init__(self, url, password):
        self.url = url
        auth = base64.b64encode(f"admin:{password}".encode()).decode()
        self.headers = {"Authorization": f"Basic {auth}"}
        # A local test container with its own self-signed certificate.
        self.ctx = ssl._create_unverified_context() if urllib.parse.urlparse(url).hostname in (
            "127.0.0.1", "localhost") else None

    def call(self, path, data=None, method=None, query=None):
        url = f"{self.url}{path}" + (f"?{urllib.parse.urlencode(query)}" if query else "")
        body = data if isinstance(data, bytes) or data is None else urllib.parse.urlencode(data).encode()
        req = urllib.request.Request(url, body, self.headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=900, context=self.ctx) as r:
                return r.read().decode()
        except urllib.error.HTTPError as err:
            raise SplunkError(err.code, f"{path}: {err.code} {err.read().decode(errors='replace')[:2000]}") from err

    def search(self, spl):
        out = self.call("/services/search/jobs/export", {
            "search": spl, "output_mode": "json", "earliest_time": "0", "latest_time": "+10y"})
        rows = [json.loads(line) for line in out.splitlines() if line.strip()]
        errors = [m["text"] for r in rows for m in r.get("messages", [])
                  if m.get("type") in ("ERROR", "FATAL")
                  or re.search(r"incomplete|finaliz|truncat", m.get("text", ""), re.I)]
        if errors:
            raise RuntimeError(f"{errors}\n{spl}")
        return [r["result"] for r in rows if "result" in r]

    def sourcetype(self):
        stanza = urllib.parse.quote(SOURCETYPE, safe="")
        try:
            self.call(f"/servicesNS/nobody/search/configs/conf-props/{stanza}", SOURCETYPE_PROPS)
        except SplunkError as err:
            if err.code != 404:
                raise
            self.call("/servicesNS/nobody/search/configs/conf-props", dict(SOURCETYPE_PROPS, name=SOURCETYPE))


def run_spl(url, password, events, batch=5000):
    sp = Splunk(url, password)
    sp.sourcetype()
    index = f"nemesiis_test_{int(time.time())}"
    sp.call("/services/data/indexes", {"name": index})
    try:
        by_source = {}
        for e in events:
            source, fields = splunk_event(e)
            by_source.setdefault(source, []).append(json.dumps(dict(fields, TestCase=e["TestCase"])))
        for source, lines in by_source.items():
            for i in range(0, len(lines), batch):
                sp.call("/services/receivers/simple", "\n".join(lines[i:i + batch]).encode(),
                        query={"index": index, "sourcetype": SOURCETYPE, "source": source})
        # Every event indexed once, with its fields extracted: count and distinct ids both exact.
        deadline = time.time() + max(180, len(events) / 200)
        while True:
            got = (sp.search(f"search index={index} | stats count, dc(TestCase) as ids") or [{}])[0]
            if (int(got.get("count", 0)), int(got.get("ids", 0))) == (len(events), len(events)):
                break
            if time.time() > deadline:
                raise RuntimeError(f"Splunk indexed {got}, expected {len(events)} events with distinct TestCase")
            time.sleep(3)
        return {("splunk", rule): {r["TestCase"] for r in sp.search(
                    f"search index={index} {read('splunk', rule)}\n| table TestCase")}
                for rule in rules()}
    finally:  # a failed cleanup must not hide the error that got us here
        try:
            sp.call(f"/services/data/indexes/{index}", method="DELETE")
        except Exception as cleanup:
            print(f"  WARN could not delete Splunk index {index}: {cleanup}", file=sys.stderr)
