import asyncio
from contextlib import asynccontextmanager
from threading import get_ident
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from subsurfer.core.config import MAX_WEB_CONCURRENCY
from subsurfer.core.handler.web import web_scanner


@pytest.fixture(autouse=True)
def disable_detectors(monkeypatch):
    monkeypatch.setattr(web_scanner, 'HAS_WAPPALYZER', False)
    monkeypatch.setattr(web_scanner, 'HAS_WEBTECH', False)


@pytest.mark.asyncio
@pytest.mark.parametrize('options, target_count, expected_workers', [
    ({}, MAX_WEB_CONCURRENCY + 3, MAX_WEB_CONCURRENCY),
    ({'concurrency': 2}, 7, 2),
    ({'concurrency': 1}, 5, 1),
    ({}, 3, 3),
    ({}, 1, 1),
    ({}, 0, 0),
])
async def test_scan_limits_workers(monkeypatch, options, target_count, expected_workers):
    scanner = web_scanner.WebScanner('example.com', silent=True, **options)
    subdomains = {f'host-{index}.example.com' for index in range(target_count)}
    tasks = set()
    scanned = []

    async def scan_subdomain(subdomain):
        tasks.add(asyncio.current_task())
        scanned.append(subdomain)
        await asyncio.sleep(0)
        return {f'https://{subdomain}': {}}

    monkeypatch.setattr(scanner, 'scan_subdomain', scan_subdomain)
    result = await scanner.scan(subdomains)

    assert len(tasks) == expected_workers
    if expected_workers == 1:
        assert tasks == {asyncio.current_task()}
    assert sorted(scanned) == sorted(subdomains)
    assert result == {
        'web_services': {f'https://{subdomain}': {} for subdomain in subdomains},
        'web_servers': set(),
        'enabled_services': set(),
        'all_urls': {},
        'cloud_endpoints': [],
    }


@pytest.mark.asyncio
async def test_scan_continues_after_subdomain_error(monkeypatch):
    scanner = web_scanner.WebScanner('example.com', silent=True, concurrency=1)

    async def scan_subdomain(subdomain):
        if subdomain == 'failed.example.com':
            raise RuntimeError('Scan failed')
        return {f'https://{subdomain}': {}}

    monkeypatch.setattr(scanner, 'scan_subdomain', scan_subdomain)
    result = await scanner.scan({'failed.example.com', 'ok.example.com'})

    assert result['web_services'] == {'https://ok.example.com': {}}


@pytest.mark.asyncio
async def test_cancelled_scan_does_not_start_pending_subdomains():
    scanner = web_scanner.WebScanner('example.com', ports=[443], silent=True, concurrency=2)
    started = asyncio.Event()
    release = asyncio.Event()
    requested_urls = []

    @asynccontextmanager
    async def get(url, **kwargs):
        requested_urls.append(url)
        if len(requested_urls) == 2:
            started.set()
        await release.wait()
        yield SimpleNamespace(status=200)

    scanner.session = SimpleNamespace(get=get)
    subdomains = {f'host-{index}.example.com' for index in range(5)}
    scan_task = asyncio.create_task(scanner.scan(subdomains))
    await asyncio.wait_for(started.wait(), timeout=2)
    scan_task.cancel()
    release.set()

    with pytest.raises(asyncio.CancelledError):
        await scan_task
    assert len(requested_urls) == 2


@pytest.mark.asyncio
async def test_scan_reuses_default_port_result_and_keeps_port_records():
    scanner = web_scanner.WebScanner('example.test', ports=[80, 8080, 443], silent=True)
    host = 'site.example.test'
    urls = [f'https://{host}', f'https://{host}:8080']
    requested_urls = []

    @asynccontextmanager
    async def get(url, **kwargs):
        requested_urls.append(url)
        yield SimpleNamespace(url=url, status=200, headers={})

    scanner.session = SimpleNamespace(get=get)

    results = await scanner.scan({host})

    assert requested_urls == urls
    assert results['web_services'] == dict.fromkeys(urls, {})
    assert results['all_urls'] == {host: [(urls[0], 80), (urls[1], 8080), (urls[0], 443)]}


@pytest.mark.asyncio
async def test_scan_tries_each_protocol_once_then_checks_dns_off_loop(monkeypatch):
    scanner = web_scanner.WebScanner('example.test', silent=True)
    host = 'site.example.test'
    scanner.session = SimpleNamespace(get=Mock(side_effect=asyncio.TimeoutError))
    scan_thread = get_ident()

    def is_host_active(subdomain):
        assert subdomain == host
        assert get_ident() != scan_thread
        return True

    monkeypatch.setattr(scanner, '_is_host_active', is_host_active)

    results = await scanner.scan({host})

    assert [call.args[0] for call in scanner.session.get.call_args_list] == [f'https://{host}', f'http://{host}']
    assert results['web_services'] == {}
    assert results['enabled_services'] == {host}


@pytest.mark.asyncio
async def test_scan_session_has_bounded_pool_and_timeouts():
    scanner = web_scanner.WebScanner('example.test', silent=True, concurrency=3)

    async with scanner:
        assert scanner.session.connector.limit == 3
        assert scanner.session.timeout.connect == 1
        assert scanner.session.timeout.total == 2

    assert scanner.session.closed


@pytest.mark.parametrize('concurrency', [0, -1, MAX_WEB_CONCURRENCY + 1, 1.5])
def test_scan_rejects_invalid_concurrency(concurrency):
    with pytest.raises(ValueError, match='Web concurrency must be an integer'):
        web_scanner.WebScanner('example.com', concurrency=concurrency)
