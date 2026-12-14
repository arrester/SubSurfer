import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace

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


@pytest.mark.parametrize('concurrency', [0, -1, MAX_WEB_CONCURRENCY + 1, 1.5])
def test_scan_rejects_invalid_concurrency(concurrency):
    with pytest.raises(ValueError, match='Web concurrency must be an integer'):
        web_scanner.WebScanner('example.com', concurrency=concurrency)
