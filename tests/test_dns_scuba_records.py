"""Raw DNS compatibility tests against pinned SG-P (2446ad72), entirely offline."""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

import pytest

from auditex.scuba_projection import project_run
from azure_tenant_audit import dns_lookup as dns
from azure_tenant_audit.collection_gaps import (
    REASON_FANOUT_LIMIT,
    TRUNCATION_ERROR_CLASS,
)
from azure_tenant_audit.collection_markers import NOT_COLLECTED
from azure_tenant_audit.collectors import dns_posture as collector
from azure_tenant_audit.graph import GraphError
from azure_tenant_audit.offline_replay import replay_coverage_rows
from azure_tenant_audit.value_rules import assess

OPERATIONS = ('spf_records', 'dkim_records', 'dmarc_records')
VECTORS = json.loads((Path(__file__).parent / 'fixtures/collect-exchange/dns-vectors-v39.json').read_text())


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail('Network access forbidden in DNS record tests')
    monkeypatch.setattr('requests.sessions.Session.request', forbidden)
    monkeypatch.setattr('socket.socket.connect', forbidden)
    monkeypatch.setattr('socket.getaddrinfo', forbidden)


class Resolver:
    def __init__(self, answers=None):
        self.answers = answers or {}
        self.calls = []

    def query(self, name, record_type):
        self.calls.append((name, record_type))
        value = self.answers.get(name, [])
        if isinstance(value, Exception):
            raise value
        return list(value)


class DetailedResolver(Resolver):
    def query_detailed(self, name, record_type):
        self.calls.append((name, record_type))
        return self.answers.get(name, dns.DnsAnswer([], 'empty'))


class Graph:
    def __init__(self, domains):
        self.domains = domains

    def get_all(self, endpoint, params):
        assert endpoint == '/domains'
        if isinstance(self.domains, Exception):
            raise self.domains
        return self.domains


def run(resolver, domains=('example.invalid',), **context):
    entries = [{'id': d, 'isVerified': True} for d in domains]
    return collector.DnsPostureCollector().run({
        'client': Graph(entries), 'dns_resolver': resolver, 'public_lookups': False, **context,
    })


def write(root, path, payload):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload) + '\n')


def bundle(root, payload, coverage=()):
    write(root, 'raw/dns_posture.json', payload)
    write(root, 'coverage.json', {'records': coverage})
    write(root, 'run-manifest.json', {
        'run_id': 't', 'platform': 'm365',
        'tenant_id': '11111111-1111-4111-8111-111111111111',
        'selected_collectors': ['dns_posture'],
    })
    projection = project_run(root, redact=False)
    return projection, projection.report


@pytest.mark.parametrize('answers,compliant,message', [
    (['v=spf1 -all'], True, 'SPF record found.'),
    (['v=spf1 ~all'], True, 'SPF record found.'),
    (['v=spf1 redirect=example.invalid'], True, 'SPF record found.'),
    (['v=spf1 +all'], False, 'SPF record found, but it does not fail unapproved senders or redirect to one that does.'),
    (['v=spf1 ?all'], False, 'SPF record found, but it does not fail unapproved senders or redirect to one that does.'),
    (['v=spf1 -ALL'], True, 'SPF record found.'),  # R102: mechanism names are case-insensitive (RFC 7208)
    (['V=SPF1 -all'], False, 'Domain name exists but no SPF records returned.'),
    (['v=spf1'], False, 'Domain name exists but no SPF records returned.'),
    (['unrelated'], False, 'Domain name exists but no SPF records returned.'),
    (['unrelated', 'v=spf1 +all', 'v=spf1 -all'], False,
     'More than one SPF record found, so receivers apply none of them.'),
    ([], False, 'Domain name exists but no answers returned.'),
])
def test_spf(answers, compliant, message):
    # SG-P:520-560: exact messages and prefix case sensitivity; the all qualifier is tokenised (R102).
    result = dns.scuba_spf_record('example.invalid', Resolver({'example.invalid': answers}))
    assert result == {'domain': 'example.invalid', 'compliant': compliant, 'message': message,
                      'rdata': answers, 'log': [{
                          'query_name': 'example.invalid', 'query_method': 'DoH',
                          'query_result': f'Query returned {len(answers)} txt records', 'query_answers': answers,
                      }]}


def test_spf_nxdomain():
    # SG-P:547-560: NXDOMAIN differs from NOERROR-empty; resolver failures raise.
    resolver = DetailedResolver({'example.invalid': dns.DnsAnswer([], 'nxdomain')})
    result = dns.scuba_spf_record('example.invalid', resolver)
    assert result['message'] == 'Domain does not exist.'
    assert result['compliant'] is False
    assert result['rdata'] == []
    assert result['log'] == [{'query_name': 'example.invalid', 'query_method': 'DoH',
                              'query_result': 'Query returned NXDomain', 'query_answers': []}]


@pytest.mark.parametrize('hit', [0, 1, 2, 3, None])
def test_dkim_selectors(hit):
    # SG-P:601-629: dashed selectors, first answer wins, last empty response retained.
    names = [f'{s}._domainkey.a.b.com' for s in
             ('selector1', 'selector2', 'selector1-a-b-com', 'selector2-a-b-com')]
    answers = ['selector1.target.invalid']  # SG-P DoH keeps CNAME data too (433-450).
    resolver = Resolver({names[hit]: answers} if hit is not None else {})
    result = dns.scuba_dkim_record('a.b.com', resolver)
    expected = names[:hit + 1] if hit is not None else names
    assert resolver.calls == [(name, 'TXT') for name in expected]
    assert result['rdata'] == (answers if hit is not None else [])
    assert result['log'] == [{'query_name': n, 'query_method': 'DoH',
                              'query_result': f'Query returned {int(hit is not None and n == names[hit])} txt records',
                              'query_answers': answers if hit is not None and n == names[hit] else []}
                             for n in expected]


@pytest.mark.parametrize('domain,expected', [('A.MAIL.ONMICROSOFT.COM', True),
                                            ('a.onmicrosoft.com', False), ('notmail.onmicrosoft.com', False)])
def test_coexistence(domain, expected):
    # SG-P:594-599,661-665: skip coexistence domains; Graph lacks this EXO property.
    assert dns.is_coexistence_domain(domain) is expected
    if expected:
        resolver = Resolver()
        assert dns.scuba_dkim_record(domain, resolver) is None
        assert dns.scuba_dmarc_record(domain, resolver) is None
        assert resolver.calls == []


@pytest.mark.parametrize('answers,expected', [
    (['v=DMARC1; p=reject'], ['v=DMARC1; p=reject']),
    (['unrelated', 'v=dmarc1; p=none'], ['v=dmarc1; p=none']),
    (['v=DMARC1; p=none', 'v=DMARC1; p=reject'], []),
    (['unrelated'], []), ([], []),
])
def test_dmarc_author(answers, expected):
    # SG-P:668-696: exactly one case-insensitive version prefix wins; otherwise walk.
    resolver = Resolver({'_dmarc.example.invalid': answers})
    result = dns.scuba_dmarc_record('example.invalid', resolver)
    assert result['rdata'] == expected
    names = ['_dmarc.example.invalid'] + ([] if expected else ['_dmarc.invalid'])
    assert resolver.calls == [(n, 'TXT') for n in names]
    assert [entry['query_name'] for entry in result['log']] == names


@pytest.mark.parametrize('parent,top,expected,names', [
    ('v=DMARC1; p=reject', None, 'v=DMARC1; p=reject', ['mail.example.invalid', 'example.invalid', 'invalid']),
    ('v=DMARC1; PSD=N; p=reject', 'v=DMARC1; p=none', 'v=DMARC1; PSD=N; p=reject', ['mail.example.invalid', 'example.invalid']),
    ('v=DMARC1; p=reject', 'v=DMARC1; PSD=Y', 'v=DMARC1; p=reject', ['mail.example.invalid', 'example.invalid', 'invalid']),
    (None, 'v=DMARC1; psd=y', 'v=DMARC1; psd=y', ['mail.example.invalid', 'example.invalid', 'invalid']),
    ('v=DMARC1; psd=yellow', 'v=DMARC1; p=none', 'v=DMARC1; p=none', ['mail.example.invalid', 'example.invalid', 'invalid']),
    ('v=DMARC1; psd=no', 'v=DMARC1; p=none', 'v=DMARC1; p=none', ['mail.example.invalid', 'example.invalid', 'invalid']),
])
def test_dmarc_walk(parent, top, expected, names):
    # SG-P:707-764: continue up the tree, word-boundary PSD stops, organisational preference.
    resolver = Resolver({f'_dmarc.{n}': [v] for n, v in
                         [('example.invalid', parent), ('invalid', top)] if v is not None})
    result = dns.scuba_dmarc_record('mail.example.invalid', resolver)
    assert result['rdata'] == [expected]
    assert resolver.calls == [(f'_dmarc.{n}', 'TXT') for n in names]
    assert [r['query_name'] for r in result['log']] == [f'_dmarc.{n}' for n in names]


def test_dmarc_psd_without_adjacent_organisational_policy():
    # SG-P:739-753: a more distant policy must not displace the PSD policy.
    resolver = Resolver({'_dmarc.b.example.invalid': ['v=DMARC1; p=reject'],
                         '_dmarc.invalid': ['v=DMARC1; psd=y']})
    assert dns.scuba_dmarc_record('a.b.example.invalid', resolver)['rdata'] == ['v=DMARC1; psd=y']
    assert resolver.calls == [(f'_dmarc.{n}', 'TXT') for n in
                              ['a.b.example.invalid', 'b.example.invalid', 'example.invalid', 'invalid']]


def test_dmarc_walk_bound():
    # SG-P:707-723: author plus seven queries, trim directly to seven labels.
    resolver = Resolver()
    row = dns.scuba_dmarc_record('a.b.c.d.e.f.g.h.invalid', resolver)
    expected = ['a.b.c.d.e.f.g.h.invalid', 'c.d.e.f.g.h.invalid', 'd.e.f.g.h.invalid',
                'e.f.g.h.invalid', 'f.g.h.invalid', 'g.h.invalid', 'h.invalid', 'invalid']
    assert resolver.calls == [(f'_dmarc.{n}', 'TXT') for n in expected]
    assert row['rdata'] == []
    assert len(row['log']) == 8


@pytest.mark.parametrize('answers', [[], ['v=spf1 -all']])
def test_ask_legacy_resolver(answers):
    result = dns._ask(Resolver({'example.invalid': answers}), 'example.invalid')
    assert result == dns.DnsAnswer(answers, 'answers' if answers else 'empty')


class Session:
    def __init__(self, payload, stage=None):
        self.payload = payload
        self.stage = stage

    def get(self, *args, **kwargs):
        if self.stage == 'transport':
            raise RuntimeError('offline transport failure')
        return self

    def raise_for_status(self):
        if self.stage == 'http':
            raise RuntimeError('HTTP 503')

    def json(self):
        if self.stage == 'json':
            raise ValueError('invalid json')
        return self.payload


@pytest.mark.parametrize('payload,outcome,records', [
    ({'Status': 0, 'Answer': [{'data': '"v=spf1 " "-all"'}, {'data': 'target.invalid'}, {}, 5]}, 'answers', ['v=spf1 -all', 'target.invalid']),
    ({'Status': 0}, 'empty', []), ({'Status': 3}, 'nxdomain', []),
    ({'Status': 0, 'Answer': [{'data': 5}]}, 'empty', []),
    ({'Status': 3, 'Answer': [{'data': '"x"'}]}, 'nxdomain', ['x']),
])
def test_doh_query_detailed_agrees(payload, outcome, records):
    client = dns.DohClient(session=Session(payload))
    assert client.query('example.invalid', 'TXT') == records
    assert client.query_detailed('example.invalid', 'TXT') == dns.DnsAnswer(records, outcome)


@pytest.mark.parametrize('payload,stage', [
    (None, 'transport'), (None, 'http'), (None, 'json'), ([], None), ({}, None),
    ({'Status': True}, None), ({'Status': 'bogus'}, None),
    ({'Status': 0, 'TC': True}, None), ({'Status': 3, 'TC': True}, None),
    *[({'Status': n}, None) for n in (1, 2, 4, 5, 99)],
    ({'Status': 2, 'Answer': [{'data': '"x"'}]}, None),
])
def test_doh_query_errors_agree(payload, stage):
    client = dns.DohClient(session=Session(payload, stage))
    with pytest.raises(dns.DohError) as legacy:
        client.query('example.invalid', 'TXT')
    with pytest.raises(dns.DohError) as detailed:
        client.query_detailed('example.invalid', 'TXT')
    assert str(legacy.value) == str(detailed.value)


def test_doh_carries_answer_types_without_changing_query_strings():
    client = dns.DohClient(session=Session({'Status': 0, 'Answer': [
        {'type': 5, 'data': 'target.invalid'}, {'type': 16, 'data': 5},
        {'type': 16, 'data': '"v=DKIM1; p=key"'}, {}, {'data': 'untyped'},
    ]}))
    records = ['target.invalid', 'v=DKIM1; p=key', 'untyped']
    assert client.query('example.invalid', 'TXT') == records
    assert client.query_detailed('example.invalid', 'TXT') == dns.DnsAnswer(
        records, 'answers', (5, 16, None))


@pytest.mark.parametrize('with_txt', [False, True])
def test_dkim_typed_cname_keeps_txt_or_doh_fallback(with_txt):
    first = 'selector1._domainkey.example.invalid'
    calls = []

    class DkimSession(Session):
        def get(self, *args, **kwargs):
            name = kwargs['params']['name']
            calls.append((name, kwargs['params']['type']))
            entries = [{'type': 5, 'data': 'target.invalid'}] if name == first else []
            if with_txt:
                entries.append({'type': 16, 'data': '"v=DKIM1; p=key"'})
            self.payload = {'Status': 0, 'Answer': entries}
            return self

    resolver = dns.CachingResolver(dns.DohClient(session=DkimSession(None)))
    result = dns.scuba_dkim_record('example.invalid', resolver)
    expected = ['v=DKIM1; p=key'] if with_txt else ['target.invalid']
    assert result['rdata'] == expected
    assert calls == [(first, 'TXT')]
    assert [entry['query_name'] for entry in result['log']] == [first]
    assert result['log'][0]['query_answers'] == expected
    # Posture and the query API still see the original CNAME data in the shared cache.
    assert resolver.query(first, 'TXT') == ['target.invalid'] + (['v=DKIM1; p=key'] if with_txt else [])


@pytest.mark.parametrize('status', [0, 3], ids=['noerror-stops', 'nxdomain-walks'])
def test_dkim_dangling_selector1_walk_depends_on_rcode(status):
    first = 'selector1._domainkey.example.invalid'
    second = 'selector2._domainkey.example.invalid'
    calls = []

    class DkimSession(Session):
        def get(self, *args, **kwargs):
            name = kwargs['params']['name']
            calls.append((name, kwargs['params']['type']))
            self.payload = {'Status': status if name == first else 0, 'Answer': {
                first: [{'type': 5, 'data': 'target.invalid'}],
                second: [{'type': 5, 'data': 'working.invalid'},
                         {'type': 16, 'data': '"v=DKIM1; p=key"'}],
            }[name]}
            return self

    resolver = dns.CachingResolver(dns.DohClient(session=DkimSession(None)))
    result = dns.scuba_dkim_record('example.invalid', resolver)
    # NOERROR keeps the non-key row (v3.9.1 EXO 3.1: key_not_published).
    # Status 3 walks on, matching SG-P:450-459,612-621; RFC 6604, not observed live.
    nxdomain = status == 3
    expected = ['v=DKIM1; p=key'] if nxdomain else ['target.invalid']
    log = [{
        'query_name': first, 'query_method': 'DoH',
        'query_result': 'Query returned NXDomain' if nxdomain else 'Query returned 1 txt records',
        'query_answers': [] if nxdomain else ['target.invalid'],
    }]
    if nxdomain:
        log.append({'query_name': second, 'query_method': 'DoH',
                    'query_result': 'Query returned 1 txt records', 'query_answers': expected})
    assert result == {'domain': 'example.invalid', 'rdata': expected, 'log': log}
    assert calls == [(first, 'TXT')] + ([(second, 'TXT')] if nxdomain else [])
    # DKIM filtering must not discard records or types from the shared query API.
    assert resolver.query_detailed(first, 'TXT') == dns.DnsAnswer(
        ['target.invalid'], 'nxdomain' if nxdomain else 'answers', (5,))


@pytest.mark.parametrize('records,message,compliant', [
    (['v=spf1 -all'], 'SPF record found.', True),
    (['unrelated'], 'Domain name exists but no SPF records returned.', False),
])
def test_spf_checks_records_before_nxdomain(records, message, compliant):
    resolver = DetailedResolver({'example.invalid': dns.DnsAnswer(records, 'nxdomain')})
    result = dns.scuba_spf_record('example.invalid', resolver)
    assert result == {'domain': 'example.invalid', 'compliant': compliant, 'message': message,
                      'rdata': records, 'log': [{
                          'query_name': 'example.invalid', 'query_method': 'DoH',
                          'query_result': 'Query returned NXDomain', 'query_answers': records,
                      }]}


def test_cache_shares_both_interfaces_and_does_not_cache_errors():
    resolver = DetailedResolver({'x': dns.DnsAnswer([], 'nxdomain')})
    cached = dns.CachingResolver(resolver)
    assert cached.query('x', 'TXT') == []
    assert cached.query_detailed('x', 'TXT').outcome == 'nxdomain'
    assert cached.query_detailed('x', 'CNAME').outcome == 'nxdomain'
    assert resolver.calls == [('x', 'TXT'), ('x', 'CNAME')]
    legacy = Resolver({'x': dns.DohError('failed')})
    cached = dns.CachingResolver(legacy)
    for _ in range(2):
        with pytest.raises(dns.DohError):
            cached.query('x', 'TXT')
    legacy.answers['x'] = ['recovered']
    assert cached.query_detailed('x', 'TXT').records == ['recovered']
    assert len(legacy.calls) == 3


def test_cache_does_not_share_mutable_record_lists():
    source = ['original']
    resolver = DetailedResolver({'x': dns.DnsAnswer(source, 'answers', (16,))})
    cached = dns.CachingResolver(resolver)
    cached.query('x', 'TXT').append('query caller mutation')
    detailed = cached.query_detailed('x', 'TXT')
    assert detailed == dns.DnsAnswer(['original'], 'answers', (16,))
    detailed.records.clear()
    source.append('upstream mutation')
    assert cached.query('x', 'TXT') == ['original']
    assert resolver.calls == [('x', 'TXT')]


def happy_resolver():
    return Resolver({'example.invalid': ['v=spf1 -all'], '_dmarc.example.invalid': ['v=DMARC1; p=reject'],
                     'selector1._domainkey.example.invalid': ['v=DKIM1; p=key']})


def test_collector_raw_records_and_projection(tmp_path):
    resolver = happy_resolver()
    result = run(resolver)
    assert result.status == 'ok'
    assert list(result.payload) == ['domains', 'domainPosture', *OPERATIONS]
    assert [c['name'] for c in result.coverage] == ['domains', 'posture:example.invalid', *OPERATIONS]
    for operation, kind in zip(OPERATIONS, ('spf', 'dkim', 'dmarc'), strict=False):
        envelope = result.payload[operation]
        assert envelope['status'] == 'ok'
        assert len(envelope['value']) == 1
        row = next(c for c in result.coverage if c['name'] == operation)
        assert row == {'collector': 'dns_posture', 'type': 'dns', 'name': operation,
                       'endpoint': f'doh://records/{kind}', 'status': 'ok', 'item_count': 1,
                       'duration_ms': row['duration_ms'], 'error_class': None, 'error': None,
                       'domain_universe': 'graph_email_service'}
    counts = Counter(resolver.calls)
    assert counts[('example.invalid', 'TXT')] == 1
    assert counts[('_dmarc.example.invalid', 'TXT')] == 1
    assert counts[('selector1._domainkey.example.invalid', 'TXT')] == 1
    projection, report = bundle(tmp_path, result.payload, result.coverage)
    for operation in OPERATIONS:
        expected = [{k: v for k, v in r.items() if k != 'log'} for r in result.payload[operation]['value']]
        assert [{k: v for k, v in r.items() if k != 'log'}
                for r in projection.rule_sections[operation]] == expected
        assert projection[operation] == expected


def test_collector_noerror_empty_spf_reaches_the_rule_view(tmp_path):
    resolver = DetailedResolver({'example.invalid': dns.DnsAnswer([], 'empty')})
    result = run(resolver)
    assert result.status == 'ok'
    row = result.payload['spf_records']['value'][0]
    assert row['domain'] == 'example.invalid'
    assert row['rdata'] == []
    assert row['compliant'] is False
    assert row['message'] == 'Domain name exists but no answers returned.'
    projection, report = bundle(tmp_path, result.payload, result.coverage)
    # Rules read the in-memory rule view, captured after the adapter and before the shape gate:
    # the empty-rdata row reaches MS.EXO.2.2 and 3.1 (product, 5 Nov 2026).
    assert [{k: v for k, v in r.items() if k != 'log'}
            for r in projection.rule_sections['spf_records']] == [{k: v for k, v in row.items() if k != 'log'}]
    # Only the model view is withheld by the digest gate; this part may flip or become irrelevant
    # when the model fallback is removed.
    assert projection['spf_records'] == NOT_COLLECTED
    section = report['sections']['spf_records']
    assert section['status'] == 'not_collected'
    assert section['reason'] == 'incomplete_shape'
    assert section['detail'] == {'field': '$', 'kind': 'unseen_shape'}


@pytest.mark.parametrize('operation,bad_name,answer', [
    ('spf_records', 'a.invalid', 'v=spf1 -all'),
    ('dkim_records', 'selector1-a-invalid._domainkey.a.invalid', 'v=DKIM1; p=key'),
    ('dmarc_records', '_dmarc.invalid', 'v=DMARC1; p=reject; psd=n'),
])
@pytest.mark.parametrize('failures', [1, 2])
def test_record_retry_is_bounded_and_operations_are_isolated(operation, bad_name, answer, failures):
    class Flaky(Resolver):
        def query(self, name, record_type):
            records = super().query(name, record_type)
            if name == bad_name and self.calls.count((name, record_type)) <= failures:
                raise dns.DohError('transient resolver failure')
            return records

    resolver = Flaky({bad_name: [answer]})
    coverage = []
    # Isolate the record path so posture cannot supply an implicit earlier retry.
    payload = collector.DnsPostureCollector()._scuba_records(
        [{'id': 'a.invalid'}], dns.CachingResolver(resolver), coverage, 'ok', None, None)
    assert resolver.calls.count((bad_name, 'TXT')) == 2
    envelope = payload[operation]
    if failures == 1:
        assert envelope['status'] == 'ok'
        assert envelope['value'][0]['rdata'] == [answer]
    else:
        assert envelope == {'value': [], 'status': 'failed', 'error_class': 'dns_resolver_error',
                            'error': 'transient resolver failure'}
    for other in set(OPERATIONS) - {operation}:
        assert payload[other]['status'] == 'ok'
        assert len(payload[other]['value']) == 1
    assert next(c for c in coverage if c['name'] == operation)['status'] == envelope['status']


@pytest.mark.parametrize('failed_operation,bad_name', [
    ('spf_records', 'b.invalid'), ('dkim_records', 'selector1-b-invalid._domainkey.b.invalid'),
    ('dmarc_records', '_dmarc.b.invalid'),
])
def test_collector_failure_isolated(tmp_path, failed_operation, bad_name):
    resolver = Resolver({bad_name: dns.DohError('offline resolver failure')})
    result = run(resolver, domains=('a.invalid', 'b.invalid', 'c.invalid'))
    assert result.status == 'partial'
    envelope = result.payload[failed_operation]
    assert envelope['status'] == 'failed'
    assert envelope['error_class'] == 'dns_resolver_error'
    assert envelope['error'] == 'offline resolver failure'
    assert [r['domain'] for r in envelope['value']] == ['a.invalid']
    assert next(c for c in result.coverage if c['name'] == failed_operation)['status'] == 'failed'
    for operation in set(OPERATIONS) - {failed_operation}:
        assert result.payload[operation]['status'] == 'ok'
        assert len(result.payload[operation]['value']) == 3
    projection, report = bundle(tmp_path, result.payload, result.coverage)
    assert projection.rule_sections[failed_operation] == NOT_COLLECTED
    assert report['sections'][failed_operation]['reason'] == 'collector_error'


def test_collector_graph_failure():
    result = run(Resolver(), client=Graph(GraphError('forbidden', status=403, request='/domains')))
    assert result.status == 'partial'
    for operation in OPERATIONS:
        assert result.payload[operation] == {'value': [], 'status': 'failed',
                                            'error_class': 'insufficient_permissions', 'error': 'forbidden'}
        assert next(c for c in result.coverage if c['name'] == operation)['status'] == 'failed'


def test_accepted_domains_define_records_but_not_verified_domain_posture():
    fixture = json.loads((Path(__file__).parent / 'fixtures/collect-exchange/dns-accepted-domains.json').read_text())
    assert fixture['source_kind'] == 'constructed'
    vector = fixture['vectors'][0]
    assert vector['vector_id'] == 'constructed.exchange-4.accepted-universe'
    resolver = Resolver()
    result = run(resolver, client=Graph(vector['graph_domains']),
                 exchange_accepted_domains={'value': vector['accepted_domains']})
    assert result.status == 'ok'
    for operation in OPERATIONS:
        assert [r['domain'] for r in result.payload[operation]['value']] == [
            'MAIL.EXAMPLE.INVALID', 'exchange-only.example.invalid']
        assert next(c for c in result.coverage if c['name'] == operation)['domain_universe'] == 'accepted_domains'
    assert [r['domain'] for r in result.payload['domainPosture']['value']] == [
        'login.example.invalid', 'mail.example.invalid', 'tenant.mail.onmicrosoft.com']
    # Posture still queries the Graph-only domain, but the record-only selectors do not.
    assert ('login.example.invalid', 'TXT') in resolver.calls
    assert ('selector1-login-example-invalid._domainkey.login.example.invalid', 'TXT') not in resolver.calls
    assert not any('coexist.example.invalid' in name for name, _ in resolver.calls)
    assert Counter(resolver.calls)[('exchange-only.example.invalid', 'TXT')] == 1


@pytest.mark.parametrize('envelope', [
    None, {}, {'value': None}, {'value': 'not rows'}, {'value': []}, {'value': [], 'status': 'ok'},
    {'value': [], 'error': 'refused'}, {'value': [], 'error_class': 'command_error'},
    {'value': [], 'status': 'failed'}, {'value': [], 'status': 'partial'},
    {'value': [], 'collection_truncated': True},
    {'value': [{'DomainName': 'incomplete.invalid'}]},
    {'value': [{'DomainName': 'incomplete.invalid', 'IsCoexistenceDomain': 'false'}]},
    {'value': [{'DomainName': ' ', 'IsCoexistenceDomain': False}]},
    {'value': [{'DomainName': 123, 'IsCoexistenceDomain': False}]},
    {'value': [None]},
    {'value': [{'DomainName': 'do-not-use.invalid', 'IsCoexistenceDomain': False}, None]},
])
def test_unusable_accepted_domains_preserve_graph_fallback_exactly(envelope):
    entries = [
        {'id': 'Email.invalid', 'isVerified': True, 'supportedServices': ['eMaIl']},
        {'id': 'no-mail.invalid', 'isVerified': True, 'supportedServices': []},
        {'id': 'missing.invalid', 'isVerified': True},
        {'id': 'non-list.invalid', 'isVerified': True, 'supportedServices': None},
        {'id': 'pending.invalid', 'isVerified': False, 'supportedServices': ['Email']},
    ]
    baseline = run(Resolver(), client=Graph(entries))
    result = run(Resolver(), client=Graph(entries), exchange_accepted_domains=envelope)
    assert result.payload == baseline.payload
    for operation in OPERATIONS:
        assert next(c for c in result.coverage if c['name'] == operation)['domain_universe'] == 'graph_email_service'


@pytest.mark.parametrize('rows', [[{'DomainName': 'coexist.invalid', 'IsCoexistenceDomain': True}]])
def test_complete_empty_accepted_universe_does_not_fall_back(rows):
    result = run(Resolver(), exchange_accepted_domains={'value': rows, 'status': 'ok'})
    for operation in OPERATIONS:
        assert result.payload[operation] == {'status': 'ok', 'value': []}
        assert next(c for c in result.coverage if c['name'] == operation)['domain_universe'] == 'accepted_domains'
    assert len(result.payload['domainPosture']['value']) == 1


def test_accepted_universe_preserves_graph_failure_safeguard():
    result = run(Resolver(), client=Graph(GraphError('forbidden', status=403, request='/domains')),
                 exchange_accepted_domains={'value': [{'DomainName': 'accepted.invalid', 'IsCoexistenceDomain': False}]})
    assert result.status == 'partial'
    for operation in OPERATIONS:
        assert result.payload[operation]['status'] == 'failed'
        assert result.payload[operation]['error_class'] == 'insufficient_permissions'
        assert result.payload[operation]['value'] == []


def test_accepted_universe_preserves_limit_and_failure_isolation(monkeypatch):
    monkeypatch.setattr(collector, 'MAX_RECORD_DOMAINS', 2)
    resolver = Resolver({'b.invalid': dns.DohError('failed')})
    result = run(resolver, domains=(), exchange_accepted_domains={'value': [
        {'DomainName': name, 'IsCoexistenceDomain': False} for name in ('a.invalid', 'b.invalid', 'c.invalid')
    ]})
    assert result.status == 'partial'
    assert result.payload['spf_records']['status'] == 'failed'
    assert [r['domain'] for r in result.payload['spf_records']['value']] == ['a.invalid']
    assert ('c.invalid', 'TXT') not in resolver.calls
    for operation in OPERATIONS:
        assert result.payload[operation]['collection_truncated'] is True
        assert result.payload[operation]['result_limit'] == 2
        row = next(c for c in result.coverage if c['name'] == operation)
        assert row['domain_universe'] == 'accepted_domains'
        assert row['status'] == ('failed' if operation == 'spf_records' else 'partial')
        if operation != 'spf_records':
            assert [r['domain'] for r in result.payload[operation]['value']] == ['a.invalid', 'b.invalid']


def test_collector_coexistence_unverified_and_blank():
    result = run(Resolver(), client=Graph([{'id': 'tenant.mail.onmicrosoft.com', 'isVerified': True},
                                         {'id': 'pending.invalid', 'isVerified': False},
                                         {'id': '', 'isVerified': True}]))
    assert len(result.payload['spf_records']['value']) == 1
    assert result.payload['dkim_records']['value'] == []
    assert result.payload['dmarc_records']['value'] == []


# ----- Only a domain that Graph calls verified is looked up -----


@pytest.mark.parametrize('flag', [{}, {'isVerified': None}, {'isVerified': 'true'}, {'isVerified': 'false'}, {'isVerified': 1},
                                  {'isVerified': 0}, {'isVerified': []}])
@pytest.mark.parametrize('accepted', [False, True])
def test_a_domain_without_a_readable_verification_flag_is_a_gap(flag, accepted, tmp_path):
    entries = [{'id': 'good.invalid', 'isVerified': True}, {'id': 'claimed.invalid', **flag}, {'id': 'pending.invalid', 'isVerified': False}]
    fetched = []

    class Fetcher:
        def get_text(self, url, *_args, **_options):
            fetched.append(url)
            return None, '', 'no network'

    resolver = Resolver({'good.invalid': ['v=spf1 -all'], 'accepted.invalid': ['v=spf1 -all'], '_mta-sts.claimed.invalid': ['v=STSv1; id=1']})
    context = {'exchange_accepted_domains': {'value': [{'DomainName': 'accepted.invalid', 'IsCoexistenceDomain': False}]}} if accepted else {}
    result = run(resolver, client=Graph(entries), public_lookups=True, https_fetcher=Fetcher(), **context)

    assert not [name for name, _ in resolver.calls if 'claimed' in name or 'pending' in name]
    assert not [url for url in fetched if 'claimed' in url or 'pending' in url]
    assert [row['domain'] for row in result.payload['domainPosture']['value']] == ['good.invalid']
    row = next(row for row in result.coverage if row['name'] == 'domains')
    assert (result.status, row['status'], row['error_class'], row['item_count']) == ('partial', 'partial', 'malformed_response', 3)
    replayed = [row for row in replay_coverage_rows('dns_posture', result.payload) if row['name'] == 'domains']
    assert [(row['status'] != 'ok', row['error_class']) for row in replayed] == [(True, 'malformed_response')]
    projection, _ = bundle(tmp_path, result.payload, result.coverage)
    if accepted:
        # The accepted domains come from Exchange, so a gap in the Graph list does not touch their records.
        assert [r['domain'] for r in result.payload['spf_records']['value']] == ['accepted.invalid']
        assert projection.rule_sections['spf_records'] != NOT_COLLECTED
    else:
        # Nobody knows whether the mail domains are all there, so their records are no whole evidence.
        for operation in OPERATIONS:
            assert (result.payload[operation]['status'], result.payload[operation]['error_class']) == ('failed', 'malformed_response')
            assert projection.rule_sections[operation] == NOT_COLLECTED


def test_collector_fanout_limit(monkeypatch, tmp_path):
    monkeypatch.setattr(collector, 'MAX_RECORD_DOMAINS', 1)
    result = run(Resolver(), domains=('a.invalid', 'b.invalid'))
    assert result.status == 'partial'
    for operation in OPERATIONS:
        envelope = result.payload[operation]
        assert envelope['collection_truncated'] is True
        assert envelope['truncation_reason'] == REASON_FANOUT_LIMIT
        assert envelope['result_limit'] == envelope['rows_collected'] == 1
        coverage = next(c for c in result.coverage if c['name'] == operation)
        assert coverage['status'] == 'partial'
        assert coverage['error_class'] == TRUNCATION_ERROR_CLASS
    projection, _ = bundle(tmp_path, result.payload, result.coverage)
    assert all(projection.rule_sections[op] == NOT_COLLECTED for op in OPERATIONS)


def test_old_payload_explains_missing_raw_records(tmp_path):
    _, report = bundle(tmp_path, {'domains': {'value': []}, 'domainPosture': {'value': []}})
    assert all(report['sections'][op]['reason'] == 'dns_records_not_saved' for op in OPERATIONS)


@pytest.mark.parametrize('vector', VECTORS, ids=lambda v: v['vector_id'])
def test_fixture_projection_round_trip(tmp_path, vector):
    payload = {name: {'status': 'ok', 'value': rows} for name, rows in vector['sections'].items()}
    projection, report = bundle(tmp_path, payload)
    for name, rows in vector['sections'].items():
        if vector['vector_id'] == 'constructed:MS.EXO.2.2v3:bad_message_null' and name == 'spf_records':
            assert projection.rule_sections[name] == NOT_COLLECTED
            assert report['sections'][name]['status'] == 'not_collected'
            assert report['sections'][name]['reason'] == 'incomplete_shape'
            assert report['sections'][name]['detail'] == {'field': 'message', 'kind': 'invalid_type'}
        else:
            assert projection.rule_sections[name] == rows


@pytest.mark.parametrize('vector', [v for v in VECTORS if 'dmarc_records' in v['sections']], ids=lambda v: v['vector_id'])
def test_fixture_dmarc_collector_round_trip(vector):
    rows = vector['sections']['dmarc_records']
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get('domain'), str):
            continue
        records = row.get('rdata')
        if not isinstance(records, list) or not all(isinstance(r, str) for r in records):
            continue
        valid = [r for r in records if re.match('^v=DMARC1', r, re.I)]
        if len(valid) > 1:
            continue
        assert records == valid  # Selected witnesses contain whole DMARC strings or empty rdata.
        domain = row['domain']
        result = run(Resolver({f'_dmarc.{domain}': valid}), domains=(domain,))
        assert result.payload['dmarc_records']['value'][0]['rdata'] == records


class FailingDetailedResolver(DetailedResolver):
    def query_detailed(self, name, record_type):
        value = super().query_detailed(name, record_type)
        if isinstance(value, Exception):
            raise value
        return value


@pytest.mark.parametrize('vector', [v for v in VECTORS if v['family'] == 'failed_lookup_step'], ids=lambda v: v['vector_id'])
def test_fixture_failed_lookup_witness(tmp_path, vector):
    # D5: a failed step stays unusable; the collector withholds the section, which projects as not collected.
    row = vector['sections']['dmarc_records'][0]
    assert [s['outcome'] for s in row['log']] == ['nxdomain', 'failed']
    record = assess(vector['policy'], vector['sections'])
    assert (record['verdict'], record['cell']) == ('not_assessed', 'domain_unusable.rdata_empty')
    answers = {s['query_name']: dns.DnsAnswer([], 'nxdomain') if s['outcome'] == 'nxdomain'
               else dns.DohError(s['query_result']) for s in row['log']}
    result = run(FailingDetailedResolver(answers), domains=(row['domain'],))
    envelope = result.payload['dmarc_records']
    assert envelope == {'value': [], 'status': 'failed', 'error_class': 'dns_resolver_error',
                        'error': row['log'][-1]['query_result']}
    projection, report = bundle(tmp_path, result.payload, result.coverage)
    assert projection.rule_sections['dmarc_records'] == NOT_COLLECTED
    assert report['sections']['dmarc_records']['reason'] == 'collector_error'
    projected = assess(vector['policy'], {'dmarc_records': projection.rule_sections['dmarc_records']})
    assert (projected['verdict'], projected['cell']) == ('not_assessed', 'section_not_collected')


def test_dmarc_ambiguous_parent_keeps_previous_policy():
    # SG-P:724-765: ambiguous parent is ignored, retaining the last usable policy.
    policy = 'v=DMARC1; p=reject'
    resolver = Resolver({'_dmarc.b.example.invalid': [policy],
                         '_dmarc.example.invalid': ['v=DMARC1; p=none', 'v=DMARC1; p=reject']})
    assert dns.scuba_dmarc_record('a.b.example.invalid', resolver)['rdata'] == [policy]
    assert resolver.calls == [(f'_dmarc.{n}', 'TXT') for n in
                              ['a.b.example.invalid', 'b.example.invalid', 'example.invalid', 'invalid']]


@pytest.mark.parametrize('operation,bad_name,unqueried', [
    ('spf_records', 'b.invalid', 'c.invalid'),
    ('dkim_records', 'selector1._domainkey.b.invalid', 'selector1._domainkey.c.invalid'),
    ('dmarc_records', '_dmarc.b.invalid', '_dmarc.c.invalid'),
])
def test_raw_operation_stops_after_first_error(operation, bad_name, unqueried):
    resolver = Resolver({bad_name: dns.DohError('failed')})
    coverage = []
    payload = collector.DnsPostureCollector()._scuba_records(
        [{'id': d} for d in ('a.invalid', 'b.invalid', 'c.invalid')], resolver, coverage, 'ok', None, None)
    assert payload[operation]['status'] == 'failed'
    assert (unqueried, 'TXT') not in resolver.calls
    assert all(payload[other]['status'] == 'ok' for other in OPERATIONS if other != operation)


def test_existing_posture_and_https_order_preserved():
    class Fetcher:
        def __init__(self):
            self.calls = []

        def get_text(self, url):
            self.calls.append(url)
            if url.startswith('https://mta-sts.'):
                return 200, 'version: STSv1\nmode: enforce\nmx: *.example.invalid\nmax_age: 86400\n', None
            return 200, '{}', None

    resolver = happy_resolver()
    resolver.answers['_mta-sts.example.invalid'] = ['v=STSv1; id=1']
    fetcher = Fetcher()
    result = run(resolver, public_lookups=True, https_fetcher=fetcher)
    assert list(result.payload) == ['domains', 'domainPosture', 'publicFootprint', *OPERATIONS]
    assert [r['name'] for r in result.coverage] == [
        'domains', 'posture:example.invalid', 'public_footprint:example.invalid', *OPERATIONS]
    assert fetcher.calls == ['https://mta-sts.example.invalid/.well-known/mta-sts.txt',
                             'https://login.microsoftonline.com/example.invalid/v2.0/.well-known/openid-configuration']
    assert result.payload['domainPosture']['value'][0]['mta_sts']['policy']['mode'] == 'enforce'
    assert result.status == 'ok'


def test_record_domain_limit_is_200_and_fixture_is_bounded():
    assert collector.MAX_RECORD_DOMAINS == 200
    assert all(n <= 11 for n in Counter(v['policy'] for v in VECTORS).values())
    assert len({v['policy'] for v in VECTORS}) == 6
    for vector in VECTORS:
        assert set(vector) == {'policy', 'vector_id', 'family', 'sections'}
        assert set(vector['sections']) <= set(OPERATIONS)
        assert 'collection_status' not in json.dumps(vector)


def test_worktree_source_is_loaded():
    assert Path(dns.__file__).resolve() == Path(__file__).resolve().parents[1] / 'src/azure_tenant_audit/dns_lookup.py'


def test_dmarc_single_label_stops_after_author():
    # SG-P:707: there is no parent when only one non-empty label remains.
    resolver = Resolver()
    assert dns.scuba_dmarc_record('invalid', resolver)['rdata'] == []
    assert resolver.calls == [('_dmarc.invalid', 'TXT')]


def test_collector_all_resolver_errors_withhold_all_operations(tmp_path):
    class Broken(Resolver):
        def query(self, name, record_type):
            raise dns.DohError('offline failure')
    result = run(Broken())
    projection, report = bundle(tmp_path, result.payload, result.coverage)
    for operation in OPERATIONS:
        assert result.payload[operation]['value'] == []
        assert result.payload[operation]['status'] == 'failed'
        assert projection.rule_sections[operation] == NOT_COLLECTED
        assert report['sections'][operation]['reason'] == 'collector_error'


def test_peak_queries_with_existing_posture():
    domain = 'a.b.c.d.e.f.g.h.invalid'
    resolver = Resolver()
    result = run(resolver, domains=(domain,))
    assert result.status == 'ok'
    assert len(result.payload['spf_records']['value'][0]['log']) == 1
    assert len(result.payload['dkim_records']['value'][0]['log']) == 4
    assert len(result.payload['dmarc_records']['value'][0]['log']) == 8
    # 13 record questions + 6 preserved fallback selectors + 3 other posture TXT names.
    assert len(resolver.calls) == 22
    assert max(Counter(resolver.calls).values()) == 1


@pytest.mark.parametrize('wrapped', [
    {'Domain': 'Contoso.com', 'IncludeSubDomains': False},
    {'Address': 'Contoso.com'},
    {'SmtpDomain': 'Contoso.com'},
])
def test_accepted_domain_wrappers_preserve_first_seen_spelling(wrapped):
    result = run(Resolver(), domains=(), exchange_accepted_domains={'value': [
        {'DomainName': wrapped, 'IsCoexistenceDomain': False},
        {'DomainName': 'contoso.COM', 'IsCoexistenceDomain': False},
    ]})
    for operation in OPERATIONS:
        assert [row['domain'] for row in result.payload[operation]['value']] == ['Contoso.com']
        assert next(c for c in result.coverage if c['name'] == operation)['domain_universe'] == 'accepted_domains'


def test_unreadable_domain_wrapper_rejects_whole_accepted_envelope():
    result = run(Resolver(), domains=('fallback.invalid',), exchange_accepted_domains={'value': [
        {'DomainName': 'do-not-use.invalid', 'IsCoexistenceDomain': False},
        {'DomainName': {'Domain': None}, 'IsCoexistenceDomain': False},
    ]})
    for operation in OPERATIONS:
        assert [row['domain'] for row in result.payload[operation]['value']] == ['fallback.invalid']
        assert next(c for c in result.coverage if c['name'] == operation)['domain_universe'] == 'graph_email_service'


def test_exchange_domain_spelling_matches_dkim_config(monkeypatch, tmp_path):
    from azure_tenant_audit.collectors.exchange_policy import ExchangePolicyCollector

    class Adapter:
        def run(self, command, **kwargs):
            if command.startswith('Get-AcceptedDomain '):
                return {'value': [
                    {'DomainName': 'Contoso.com', 'IsCoexistenceDomain': False},
                    {'DomainName': 'contoso.COM', 'IsCoexistenceDomain': False},
                ]}
            if 'Get-DkimSigningConfig ' in command:
                return {'value': [{'Domain': 'Contoso.com', 'Enabled': True}]}
            return {'value': []}

    monkeypatch.setattr('azure_tenant_audit.collectors.exchange_policy.get_adapter', lambda _: Adapter())
    exchange = ExchangePolicyCollector().run({})
    result = run(Resolver(), domains=(), exchange_accepted_domains=exchange.payload['acceptedDomains'])
    write(tmp_path, 'raw/exchange_policy.json', exchange.payload)
    projection, _ = bundle(tmp_path, result.payload, exchange.coverage + result.coverage)
    assert projection['dkim_config'][0]['Domain'] == 'Contoso.com'
    for operation in OPERATIONS:
        assert [row['domain'] for row in result.payload[operation]['value']] == ['Contoso.com']
        # The product's DKIM rule joins these exact strings.
        assert projection.rule_sections[operation][0]['domain'] == projection.rule_sections['dkim_config'][0]['Domain']


# ----- Malformed DoH headers are unknown, never absent -----


@pytest.mark.parametrize('payload', [
    {'Status': 0.5}, {'Status': 3.5}, {'Status': -0.5}, {'Status': float('nan')}, {'Status': float('inf')}, {'Status': [0]},
    {'Status': None}, {'Status': '3.5'},
    *[{'Status': status, 'TC': flag} for status in (0, 3) for flag in ('true', 'false', '', 1, 0, [], {})],
])
def test_a_malformed_doh_header_is_unknown_and_not_kept(payload):
    session = Session(payload)
    client = dns.DohClient(session=session, endpoint='https://resolver.invalid/token-in-path')
    resolver = dns.CachingResolver(client)
    with pytest.raises(dns.DohError) as refused:
        resolver.query('example.invalid', 'TXT')
    assert 'token-in-path' not in str(refused.value) and resolver.cache == {}
    # The same question is asked again, and a readable answer then counts.
    session.payload = {'Status': 3}
    assert resolver.query_detailed('example.invalid', 'TXT') == dns.DnsAnswer([], 'nxdomain')


@pytest.mark.parametrize('payload,outcome', [
    ({'Status': 0, 'TC': False}, 'empty'), ({'Status': 3, 'TC': None}, 'nxdomain'), ({'Status': 3.0}, 'nxdomain'), ({'Status': '3'}, 'nxdomain'),
])
def test_a_readable_doh_header_still_counts(payload, outcome):
    assert dns.DohClient(session=Session(payload)).query_detailed('example.invalid', 'TXT') == dns.DnsAnswer([], outcome)


# ----- An inherited DMARC record names the parent it came from -----

POLICY, OTHER = 'v=DMARC1; p=reject', 'v=DMARC1; p=none'
PSD = 'v=DMARC1; p=reject; psd=y'


@pytest.mark.parametrize('answers,record,source', [
    # The two records of b are skipped, although one of them reads like the record that is selected above.
    ({'b.example.invalid': [POLICY, OTHER], 'example.invalid': [POLICY]}, POLICY, 'example.invalid'),
    ({'b.example.invalid': [OTHER, POLICY], 'example.invalid': [POLICY]}, POLICY, 'example.invalid'),
    ({'b.example.invalid': [POLICY], 'example.invalid': [POLICY, OTHER]}, POLICY, 'b.example.invalid'),
    ({'b.example.invalid': [POLICY], 'example.invalid': [POLICY]}, POLICY, 'example.invalid'),
    # A public suffix gives way to the policy one label below it, and to no other.
    ({'b.example.invalid': [POLICY, OTHER], 'example.invalid': [POLICY], 'invalid': [PSD]}, POLICY, 'example.invalid'),
    ({'b.example.invalid': [PSD, OTHER], 'invalid': [PSD]}, PSD, 'invalid'),
])
def test_an_inherited_dmarc_record_names_the_parent_that_was_selected(answers, record, source):
    resolver = Resolver({f'_dmarc.{name}': records for name, records in answers.items()})
    dmarc = dns.collect_domain_posture('a.b.example.invalid', resolver, dkim_selectors=())['dmarc']
    assert (dmarc['raw'], dmarc['inherited'], dmarc['query_name']) == (record, True, f'_dmarc.{source}')
    names = [name for name, _ in resolver.calls if name.startswith('_dmarc.')]
    assert names == ['_dmarc.a.b.example.invalid', '_dmarc.b.example.invalid', '_dmarc.example.invalid', '_dmarc.invalid']


def test_the_source_of_an_inherited_dmarc_record_costs_no_extra_query():
    resolver = Resolver({'_dmarc.c.d.e.f.g.h.invalid': [POLICY, OTHER], '_dmarc.h.invalid': [POLICY]})
    dmarc = dns.collect_domain_posture('a.b.c.d.e.f.g.h.invalid', resolver, dkim_selectors=())['dmarc']
    assert dmarc['query_name'] == '_dmarc.h.invalid'
    assert len([name for name, _ in resolver.calls if name.startswith('_dmarc.')]) == 8


# ----- Report addresses and BIMI -----


@pytest.mark.parametrize('entry,counts', [
    ('mailto:a@example.invalid', True), (' MAILTO:a@example.invalid!10m ', True), ('mailto:a@example.invalid?subject=x', True),
    ('mailto:?to=a@example.invalid', True), ('mailto:"a@b"@example.invalid', True),
    ('mailto:?To=a%40example.invalid!5k', True), ('mailto:?subject=x&to=a@example.invalid', True), ('mailto:a%40example.invalid', True),
    ('mailto:@example.invalid?to=a@example.invalid', True), ('mailto:reports@dmarc.cyber.dhs.gov%2Ca@example.invalid', True),
    ('mailto:?to=@example.invalid', False), ('mailto:?to=a@', False), ('mailto:?subject=a@example.invalid', False),
    ('mailto:?cc=a@example.invalid', False), ('mailto:?to=%40', False),
    # CISA's address is no contact of the organisation, however it is written.
    ('mailto:reports@dmarc.cyber.dhs.gov', False), ('mailto:?to=reports@dmarc.cyber.dhs.gov', False),
    ('mailto:Reports%40dmarc.cyber.dhs.gov?subject=x!10m', False),
    ('mailto:@example.invalid', False), ('mailto:a@', False), ('mailto:@', False), ('mailto: @ ', False), ('mailto:a@!10m', False),
    ('mailto:a@?subject=b@example.invalid', False), ('mailto:@!10m', False), ('mailto:nobody', False), ('mailto:', False),
    ('https://a@example.invalid', False), ('a@example.invalid', False), ('', False),
])
def test_only_a_whole_mailbox_is_a_report_address(entry, counts):
    assert dns.own_report_addresses([entry]) == ([entry] if counts else [])
    whole = 'mailto:reports@example.invalid'
    assert dns.own_report_addresses([entry, whole]) == ([entry, whole] if counts else [whole])


def test_the_parser_keeps_an_incomplete_report_address_as_it_was():
    parsed = dns.parse_dmarc('v=DMARC1; p=reject; ruf=mailto:@example.invalid,mailto:nobody')
    assert parsed['forensic_addresses'] == ['mailto:@example.invalid', 'mailto:nobody']
    assert parsed['forensic_addresses_invalid'] == ['mailto:nobody']


@pytest.mark.parametrize('records,logo', [
    ([], None), (['unrelated'], None), (['unrelated', 'v=BIMI1; l=https://example.invalid/a.svg'], 'https://example.invalid/a.svg'),
    (['v=BIMI1; l=', 'v=BIMI1; l=https://example.invalid/b.svg'], ''),
])
def test_each_bimi_record_is_parsed_once(records, logo, monkeypatch):
    parsed, parse = [], dns.parse_bimi
    monkeypatch.setattr(dns, 'parse_bimi', lambda record: parsed.append(record) or parse(record))
    summary = dns._summarize_bimi(records)
    assert parsed == (records if logo is None else records[:next(i for i, r in enumerate(records) if 'BIMI1' in r) + 1])
    assert (summary['present'], summary.get('logo_url')) == (logo is not None, logo)
