from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from bs4 import BeautifulSoup
from requests.structures import CaseInsensitiveDict

from subsurfer.core.handler.web import web_scanner


@pytest.fixture
def scanner(monkeypatch):
    monkeypatch.setattr(web_scanner, 'HAS_WAPPALYZER', False)
    monkeypatch.setattr(web_scanner, 'HAS_WEBTECH', False)
    scanner = web_scanner.WebScanner('example.test', ports=[443], silent=True)
    scanner.session = SimpleNamespace(get=Mock())
    monkeypatch.setattr(scanner, '_is_host_active', Mock(return_value=False))
    return scanner


@pytest.mark.asyncio
async def test_wappalyzer_adds_inventory_from_dns_and_existing_response(scanner, monkeypatch):
    html = '<script src="https://storage.googleapis.com/archive-assets/script.js"></script>'
    webpage = SimpleNamespace(
        url='https://redirected-assets.s3.amazonaws.com/',
        headers={'Link': '<https://inventoryacct.blob.core.windows.net>; rel="preconnect"'},
        html=html,
        parsed_html=BeautifulSoup(html, 'html.parser'),
    )
    response = SimpleNamespace(status=200, url=webpage.url, headers=webpage.headers, text=AsyncMock(return_value=html))
    scanner.session.get.return_value = AsyncMock(__aenter__=AsyncMock(return_value=response))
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
    make_webpage.assert_called_once_with(webpage.url, html=html, headers=webpage.headers)
    scanner.session.get.assert_called_once()
    assert str(scanner.session.get.call_args.args[0]) == f'https://{subdomain}'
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

    def initialize(instance, options):
        instance.timeout = 10
        instance.USER_AGENT = 'SubSurfer test'

    monkeypatch.setattr(web_scanner.webtech.WebTech, '__init__', initialize)
    monkeypatch.setattr(
        web_scanner.webtech.WebTech, 'perform',
        lambda instance, target: {'tech': [{'name': 'Example', 'version': '1.0'}]},
    )
    response = SimpleNamespace(
        status=200,
        url='https://site.example.test',
        headers=CaseInsensitiveDict({
            'Content-Type': 'text/html',
            'Content-Location': 'https://staticacct.blob.core.windows.net',
        }),
        text=AsyncMock(return_value='<a href="https://published-assets.s3.amazonaws.com/item">File</a>'),
        cookies={},
    )
    scanner.session.get.return_value = AsyncMock(__aenter__=AsyncMock(return_value=response))
    sync_fetch = Mock(side_effect=AssertionError('WebTech must reuse the async fetch'))
    monkeypatch.setattr(web_scanner.webtech.target, 'get', sync_fetch)

    results = await scanner.scan({'site.example.test'})

    assert results['web_services'] == {
        'https://site.example.test': {'Example': {'versions': ['1.0'], 'categories': []}}
    }
    assert {finding['endpoint']: finding['sources'] for finding in results['cloud_endpoints']} == {
        'published-assets.s3.amazonaws.com': ['page-link'],
        'staticacct.blob.core.windows.net': ['response-header'],
    }
    scanner.session.get.assert_called_once()
    assert str(scanner.session.get.call_args.args[0]) == 'https://site.example.test'
    expected_headers = None if wappalyzer_fails else {'User-Agent': 'SubSurfer test'}
    assert scanner.session.get.call_args.kwargs['headers'] == expected_headers
    response.text.assert_awaited_once()
    sync_fetch.assert_not_called()
    scanner._is_host_active.assert_not_called()


@pytest.mark.asyncio
async def test_http_fallback_uses_headers_without_reading_body(scanner):
    response = SimpleNamespace(
        status=200,
        url='https://site.example.test',
        headers={'Link': '<https://storage.googleapis.com/public-assets/img.png>; rel="preload"'},
        text=AsyncMock(),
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
    response.text.assert_not_awaited()
    scanner._is_host_active.assert_not_called()
