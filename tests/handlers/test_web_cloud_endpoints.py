import asyncio
from http.cookies import SimpleCookie
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from subsurfer.core.handler.web import web_scanner


@pytest.fixture
def scanner(monkeypatch):
    monkeypatch.setattr(web_scanner, 'HAS_WAPPALYZER', False)
    monkeypatch.setattr(web_scanner, 'HAS_WEBTECH', False)
    scanner = web_scanner.WebScanner('example.test', ports=[443], silent=True)
    scanner.session = SimpleNamespace(get=Mock())
    monkeypatch.setattr(scanner, '_is_host_active', Mock(return_value=False))
    return scanner


def mock_response(scanner, url, headers, html):
    response = SimpleNamespace(
        status=200,
        url=url,
        headers=headers,
        history=(),
        charset='utf-8',
        cookies=SimpleCookie('test_cookie=value'),
        content=SimpleNamespace(readexactly=AsyncMock(
            side_effect=asyncio.IncompleteReadError(html.encode(), web_scanner.MAX_WEB_BODY_BYTES),
        )),
    )
    scanner.session.get.return_value = AsyncMock(__aenter__=AsyncMock(return_value=response))
    return response


@pytest.mark.asyncio
async def test_wappalyzer_adds_inventory_from_dns_and_existing_response(scanner):
    if not hasattr(web_scanner, 'WebPage'):
        pytest.skip('Wappalyzer is unavailable')
    response = mock_response(
        scanner,
        url='https://redirected-assets.s3.amazonaws.com/',
        headers={'Link': '<https://inventoryacct.blob.core.windows.net>; rel="preconnect"'},
        html='<script src="https://storage.googleapis.com/archive-assets/script.js"></script>',
    )
    analysis = {'Example': {'versions': [], 'categories': []}}
    scanner.wappalyzer = SimpleNamespace(analyze_with_versions_and_categories=Mock(return_value=analysis))

    subdomain = 'dns-assets.s3.amazonaws.com'
    results = await scanner.scan({subdomain})

    assert results['web_services'] == {f'https://{subdomain}': analysis}
    assert results['web_servers'] == {subdomain}
    assert {finding['endpoint']: finding['sources'] for finding in results['cloud_endpoints']} == {
        'dns-assets.s3.amazonaws.com': ['dns'],
        'redirected-assets.s3.amazonaws.com': ['response-url'],
        'inventoryacct.blob.core.windows.net': ['response-header'],
        'storage.googleapis.com/archive-assets': ['page-link'],
    }
    scanner.session.get.assert_called_once_with(f'https://{subdomain}', headers=None)
    response.content.readexactly.assert_awaited_once_with(web_scanner.MAX_WEB_BODY_BYTES)
    scanner._is_host_active.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize('wappalyzer_fails', [False, True])
async def test_webtech_uses_existing_request_for_cloud_inventory(scanner, monkeypatch, wappalyzer_fails):
    if not hasattr(web_scanner, 'webtech'):
        pytest.skip('WebTech is unavailable')
    monkeypatch.setattr(web_scanner, 'HAS_WEBTECH', True)
    if wappalyzer_fails:
        scanner.wappalyzer = SimpleNamespace()
        monkeypatch.setattr(web_scanner, 'WebPage', Mock(side_effect=ValueError), raising=False)
    perform = Mock(return_value={'tech': [{'name': 'Example', 'version': '1.0'}]})
    initialize = Mock(return_value=SimpleNamespace(perform=perform))
    monkeypatch.setattr(web_scanner.webtech, 'WebTech', initialize)
    fetch = Mock(side_effect=AssertionError('WebTech made an extra HTTP request'))
    monkeypatch.setattr(web_scanner.webtech.target, 'get', fetch)

    response = mock_response(
        scanner,
        url='https://site.example.test',
        headers={
            'Content-Type': 'text/html',
            'Content-Location': 'https://staticacct.blob.core.windows.net',
        },
        html='<a href="https://published-assets.s3.amazonaws.com/item">File</a>',
    )
    subdomains = {'site.example.test', 'other.example.test'}
    results = await scanner.scan(subdomains)

    assert results['web_services'] == {
        f'https://{subdomain}': {'Example': {'versions': ['1.0'], 'categories': []}}
        for subdomain in subdomains
    }
    assert {finding['endpoint']: finding['sources'] for finding in results['cloud_endpoints']} == {
        'published-assets.s3.amazonaws.com': ['page-link'],
        'staticacct.blob.core.windows.net': ['response-header'],
    }
    initialize.assert_called_once_with(options={'json': True})
    assert {call.args[0].data['url'] for call in perform.call_args_list} == set(results['web_services'])
    for call in perform.call_args_list:
        assert call.args[0].data['cookies'] == {'test_cookie': 'value'}
        assert call.args[0].data['headers']['content-type'] == ('text/html', 'Content-Type')
    assert scanner.session.get.call_count == response.content.readexactly.await_count == 2
    fetch.assert_not_called()
    scanner._is_host_active.assert_not_called()


@pytest.mark.asyncio
async def test_wappalyzer_only_reads_body_prefix(scanner):
    if not hasattr(web_scanner, 'WebPage'):
        pytest.skip('Wappalyzer is unavailable')
    url = 'https://site.example.test'
    response = mock_response(scanner, url=url, headers={}, html='')
    body = b' ' * (web_scanner.MAX_WEB_BODY_BYTES - 1) + 'é'.encode() + b'outside-prefix'
    response.content.readexactly.side_effect = lambda n: body[:n]
    analyze = Mock(return_value={})
    scanner.wappalyzer = SimpleNamespace(analyze_with_versions_and_categories=analyze)

    assert await scanner.check_web_server('site.example.test') == (True, url, {})

    response.content.readexactly.assert_awaited_once_with(web_scanner.MAX_WEB_BODY_BYTES)
    assert analyze.call_args.args[0].html == body[:web_scanner.MAX_WEB_BODY_BYTES].decode(errors='replace')


@pytest.mark.asyncio
async def test_http_fallback_uses_headers_without_reading_body(scanner):
    response = SimpleNamespace(
        status=200,
        url='https://site.example.test',
        headers={'Link': '<https://storage.googleapis.com/public-assets/img.png>; rel="preload"'},
        history=(SimpleNamespace(
            url='https://site.example.test/old',
            headers={'Link': '<https://redirect-assets.s3.amazonaws.com>; rel="preconnect"'},
        ),),
        content=SimpleNamespace(readexactly=AsyncMock()),
    )
    scanner.session.get.return_value = AsyncMock(__aenter__=AsyncMock(return_value=response))

    results = await scanner.scan({'site.example.test'})

    assert results['web_services'] == {'https://site.example.test': {}}
    assert {finding['endpoint']: finding['sources'] for finding in results['cloud_endpoints']} == {
        'redirect-assets.s3.amazonaws.com': ['response-header'],
        'storage.googleapis.com/public-assets': ['response-header'],
    }
    scanner.session.get.assert_called_once()
    response.content.readexactly.assert_not_awaited()
    scanner._is_host_active.assert_not_called()
