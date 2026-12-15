import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from multidict import CIMultiDict
from yarl import URL

from subsurfer.core.handler.web import request_pacer, web_scanner


@pytest.fixture
def clock(monkeypatch):
    clock = SimpleNamespace(now=0.0)
    loop = SimpleNamespace(time=lambda: clock.now)

    async def sleep(delay):
        clock.now += delay
        await asyncio.sleep(0)

    monkeypatch.setattr(request_pacer, 'asyncio', SimpleNamespace(
        Lock=asyncio.Lock, Event=asyncio.Event, get_running_loop=lambda: loop, sleep=sleep,
    ))
    monkeypatch.setattr(request_pacer.random, 'uniform', lambda lower, upper: upper)
    return clock


@pytest.fixture
def make_scanner(monkeypatch):
    monkeypatch.setattr(web_scanner, 'HAS_WAPPALYZER', False)
    monkeypatch.setattr(web_scanner, 'HAS_WEBTECH', False)

    def make(get, *, concurrency=1, ports=(443,)):
        scanner = web_scanner.WebScanner('example.test', ports=list(ports), silent=True,
                                         concurrency=concurrency)
        scanner.session = SimpleNamespace(get=get)
        monkeypatch.setattr(scanner, '_is_host_active', lambda subdomain: False)
        return scanner

    return make


def response(url, status=200, headers=None, html=''):
    return SimpleNamespace(
        url=URL(url), status=status, headers=CIMultiDict(headers or {}),
        history=(), text=AsyncMock(return_value=html),
        content=SimpleNamespace(read=AsyncMock(return_value=html.encode())),
    )


def gaps(starts):
    return [end - start for start, end in zip(starts, starts[1:])]


@pytest.mark.asyncio
async def test_global_pacing_spreads_requests_even_after_idle_time(clock, make_scanner):
    starts = []
    urls = []

    @asynccontextmanager
    async def get(url, *, allow_redirects, **kwargs):
        assert allow_redirects is False
        target = URL(url)
        urls.append(target)
        starts.append(clock.now)
        if len(starts) == 1:
            clock.now += 3.0
        if target.host == 'redirect.example.test' and target.path == '/':
            yield response(url, 302, {'Location': '/destination'})
        else:
            yield response(url)

    hosts = {'redirect.example.test', 'second.example.test', 'third.example.test'}
    result = await make_scanner(get, concurrency=3).scan(hosts)

    assert result['web_servers'] == hosts
    assert len(urls) == 4
    assert set(urls) == {URL(f'https://{host}') for host in hosts} | {
        URL('https://redirect.example.test/destination'),
    }
    assert gaps(starts) == pytest.approx([3.0, 0.11, 0.11])


@pytest.mark.asyncio
@pytest.mark.parametrize('signals', [(403, 403), (429,), ('challenge',), ('reset', 'reset')])
async def test_block_signals_widen_request_spacing(clock, make_scanner, signals):
    pending_signals = iter(signals)
    starts = []

    @asynccontextmanager
    async def get(url, **kwargs):
        starts.append(clock.now)
        signal = next(pending_signals, 200)
        if signal == 'reset':
            raise ConnectionResetError('Connection reset by peer')
        if signal == 'challenge':
            yield response(url, headers={'Content-Type': 'text/html'},
                           html='<html><head><title>Access Denied</title></head></html>')
        else:
            yield response(url, signal)

    hosts = {f'host-{index}.example.test' for index in range(len(signals) + 2)}
    await make_scanner(get).scan(hosts)

    first_backoff = len(signals) - 1
    spacing = gaps(starts)
    assert spacing[:first_backoff] == pytest.approx([0.11] * first_backoff)
    assert spacing[first_backoff:first_backoff + 2] == pytest.approx([0.21, 0.21])


@pytest.mark.asyncio
async def test_backoff_limits_in_flight_requests(clock, make_scanner):
    requested = []
    healthy_started = asyncio.Event()
    second_healthy_started = asyncio.Event()
    release_healthy = asyncio.Event()

    @asynccontextmanager
    async def get(url, **kwargs):
        requested.append(url)
        if len(requested) == 1:
            yield response(url, 429)
        elif len(requested) == 2:
            healthy_started.set()
            await release_healthy.wait()
            yield response(url)
        else:
            second_healthy_started.set()
            yield response(url)

    hosts = {'first.example.test', 'second.example.test', 'third.example.test'}
    scan = asyncio.create_task(make_scanner(get, concurrency=2).scan(hosts))
    try:
        await asyncio.wait_for(healthy_started.wait(), timeout=1)
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(second_healthy_started.wait(), timeout=0.05)
    finally:
        release_healthy.set()
        await asyncio.wait_for(scan, timeout=1)

    assert second_healthy_started.is_set()
    assert len(requested) == 3


@pytest.mark.asyncio
async def test_backoff_recovers_one_level_at_a_time(clock, make_scanner, monkeypatch):
    monkeypatch.setattr(request_pacer, '_BASE_INTERVAL', 0.2)
    starts = []

    @asynccontextmanager
    async def get(url, **kwargs):
        status = 429 if len(starts) < 2 else 200
        starts.append(clock.now)
        yield response(url, status)

    hosts = {f'host-{index}.example.test' for index in range(24)}
    await make_scanner(get).scan(hosts)

    # Eight clean responses permit the first step. The second also needs five quiet seconds.
    assert gaps(starts) == pytest.approx([0.42] + [0.82] * 8 + [0.42] * 12 + [0.22] * 2)


@pytest.mark.asyncio
async def test_denied_host_and_backoff_reset_on_next_scan(clock, make_scanner):
    urls = []
    starts = []
    denied = True

    @asynccontextmanager
    async def get(url, **kwargs):
        urls.append(URL(url))
        starts.append(clock.now)
        yield response(url, 429 if denied else 200)

    scanner = make_scanner(get, ports=(443, 8443))
    await scanner.scan({'site.example.test'})

    assert urls == [URL('https://site.example.test')]

    denied = False
    urls.clear()
    starts.clear()
    await scanner.scan({'site.example.test'})

    assert urls == [URL('https://site.example.test'), URL('https://site.example.test:8443')]
    assert starts == pytest.approx([0.0, 0.11])
