import asyncio
from contextlib import asynccontextmanager
from http.cookies import SimpleCookie
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from bs4 import BeautifulSoup

from subsurfer.core.handler.web import web_scanner


@pytest.fixture
def scanner(monkeypatch):
    monkeypatch.setattr(web_scanner, 'HAS_WAPPALYZER', False)
    monkeypatch.setattr(web_scanner, 'HAS_WEBTECH', False)
    scanner = web_scanner.WebScanner('example.test', ports=[443], silent=True)
    scanner.session = SimpleNamespace(get=Mock())
    monkeypatch.setattr(scanner, '_is_host_active', Mock(return_value=False))
    return scanner


def mock_response(url, headers, html=''):
    return SimpleNamespace(
        status=200,
        url=url,
        headers=headers,
        charset='utf-8',
        cookies=SimpleCookie('test_cookie=value'),
        content=SimpleNamespace(readexactly=AsyncMock(
            side_effect=asyncio.IncompleteReadError(html.encode(), web_scanner.MAX_WEB_BODY_BYTES),
        )),
    )


@pytest.mark.asyncio
async def test_wappalyzer_adds_inventory_from_dns_and_existing_response(scanner, monkeypatch):
    html = '<script src="https://storage.googleapis.com/archive-assets/script.js"></script>'
    response = mock_response(
        url='https://redirected-assets.s3.amazonaws.com/',
        headers={'Link': '<https://inventoryacct.blob.core.windows.net>; rel="preconnect"'},
        html=html,
    )
    scanner.session.get.return_value = AsyncMock(__aenter__=AsyncMock(return_value=response))
    webpage = SimpleNamespace(parsed_html=BeautifulSoup(html, 'html.parser'))
    make_webpage = Mock(return_value=webpage)
    monkeypatch.setattr(web_scanner, 'WebPage', make_webpage, raising=False)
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
    make_webpage.assert_called_once_with(response.url, html=html, headers=response.headers)
    scanner.session.get.assert_called_once()
    assert str(scanner.session.get.call_args.args[0]) == f'https://{subdomain}'
    assert scanner.session.get.call_args.kwargs['headers'] is None
    response.content.readexactly.assert_awaited_once_with(web_scanner.MAX_WEB_BODY_BYTES)
    scanner._is_host_active.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize('wappalyzer_fails', [False, True])
async def test_webtech_uses_existing_request_for_cloud_inventory(scanner, monkeypatch, wappalyzer_fails):
    if not hasattr(web_scanner, 'webtech'):
        pytest.skip('WebTech is unavailable')
    monkeypatch.setattr(web_scanner, 'HAS_WEBTECH', True)
    if wappalyzer_fails:
        monkeypatch.setattr(web_scanner, 'WebPage', Mock(), raising=False)
        scanner.wappalyzer = SimpleNamespace(
            analyze_with_versions_and_categories=Mock(side_effect=RuntimeError('Analysis failed')),
        )
    perform = Mock(return_value={'tech': [{'name': 'Example', 'version': '1.0'}]})
    initialize = Mock(return_value=SimpleNamespace(perform=perform))
    monkeypatch.setattr(web_scanner.webtech, 'WebTech', initialize)
    fetch = Mock(side_effect=AssertionError('WebTech made an extra HTTP request'))
    monkeypatch.setattr(web_scanner.webtech.target, 'get', fetch)

    subdomains = {'site.example.test', 'other.example.test'}
    responses = {
        f'https://{subdomain}': mock_response(
            url=f'https://{subdomain}',
            headers={
                'Content-Type': 'text/html',
                'Content-Location': 'https://staticacct.blob.core.windows.net',
            },
            html='<a href="https://published-assets.s3.amazonaws.com/item">File</a>',
        )
        for subdomain in subdomains
    }

    @asynccontextmanager
    async def get(url, **kwargs):
        yield responses[str(url)]

    scanner.session.get.side_effect = get
    results = await scanner.scan(subdomains)

    assert results['web_services'] == {
        url: {'Example': {'versions': ['1.0'], 'categories': []}} for url in responses
    }
    assert {finding['endpoint']: finding['sources'] for finding in results['cloud_endpoints']} == {
        'published-assets.s3.amazonaws.com': ['page-link'],
        'staticacct.blob.core.windows.net': ['response-header'],
    }
    initialize.assert_called_once_with(options={'json': True})
    assert {call.args[0].data['url'] for call in perform.call_args_list} == set(responses)
    for call in perform.call_args_list:
        assert call.args[0].data['cookies'] == {'test_cookie': 'value'}
        assert call.args[0].data['headers']['content-type'] == ('text/html', 'Content-Type')
    assert scanner.session.get.call_count == len(responses)
    expected_headers = None
    if not wappalyzer_fails:
        expected_headers = {'User-Agent': web_scanner.webtech.webtech.default_user_agent()}
    for call in scanner.session.get.call_args_list:
        assert call.kwargs['headers'] == expected_headers
    for response in responses.values():
        response.content.readexactly.assert_awaited_once_with(web_scanner.MAX_WEB_BODY_BYTES)
    fetch.assert_not_called()
    scanner._is_host_active.assert_not_called()


@pytest.mark.asyncio
async def test_wappalyzer_only_reads_body_prefix(scanner):
    if not hasattr(web_scanner, 'WebPage'):
        pytest.skip('Wappalyzer is unavailable')
    url = 'https://site.example.test'
    response = mock_response(url=url, headers={})
    scanner.session.get.return_value = AsyncMock(__aenter__=AsyncMock(return_value=response))
    body = b' ' * (web_scanner.MAX_WEB_BODY_BYTES - 1) + 'é'.encode() + b'outside-prefix'
    response.content.readexactly.side_effect = lambda n: body[:n]
    analyze = Mock(return_value={})
    scanner.wappalyzer = SimpleNamespace(analyze_with_versions_and_categories=analyze)

    assert await scanner.check_web_server('site.example.test') == (True, url, {})

    response.content.readexactly.assert_awaited_once_with(web_scanner.MAX_WEB_BODY_BYTES)
    assert analyze.call_args.args[0].html == body[:web_scanner.MAX_WEB_BODY_BYTES].decode(errors='replace')


@pytest.mark.asyncio
async def test_http_fallback_uses_headers_without_reading_body(scanner):
    response = mock_response(
        url='https://site.example.test/new',
        headers={'Link': '<https://storage.googleapis.com/public-assets/img.png>; rel="preload"'},
    )
    redirect = SimpleNamespace(
        status=302,
        url='https://site.example.test',
        headers={
            'Location': '/new',
            'Link': '<https://redirect-assets.s3.amazonaws.com>; rel="preconnect"',
        },
    )
    responses = iter((redirect, response))

    @asynccontextmanager
    async def get(url, **kwargs):
        yield next(responses)

    scanner.session.get.side_effect = get
    results = await scanner.scan({'site.example.test'})

    assert results['web_services'] == {'https://site.example.test': {}}
    assert {finding['endpoint']: finding['sources'] for finding in results['cloud_endpoints']} == {
        'redirect-assets.s3.amazonaws.com': ['response-header'],
        'storage.googleapis.com/public-assets': ['response-header'],
    }
    assert [str(call.args[0]) for call in scanner.session.get.call_args_list] == [
        'https://site.example.test', 'https://site.example.test/new',
    ]
    assert all(call.kwargs['allow_redirects'] is False for call in scanner.session.get.call_args_list)
    response.content.readexactly.assert_not_awaited()
    scanner._is_host_active.assert_not_called()
